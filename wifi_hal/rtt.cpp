/*
 * Copyright (C) 2017 The Android Open Source Project
 * Portions copyright (C) 2017 Broadcom Limited
 * Portions copyright 2015-2020 NXP
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include <stdint.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netlink/genl/genl.h>
#include <netlink/genl/family.h>
#include <netlink/genl/ctrl.h>
#include <linux/rtnetlink.h>
#include <netpacket/packet.h>
#include <linux/filter.h>
#include <linux/errqueue.h>

#include <linux/pkt_sched.h>
#include <netlink/object-api.h>
#include <netlink/netlink.h>
#include <netlink/socket.h>

#include "nl80211_copy.h"

#define LOG_TAG  "WifiHAL"

#include <utils/Log.h>
#include <utils/String8.h>

#include "common.h"
#include "cpp_bindings.h"

using namespace android;
#define RTT_RESULT_SIZE (sizeof(wifi_rtt_result))

typedef enum {
    NXP_ATTR_RTT_INVALID = 0,
    NXP_ATTR_RTT_CAPA,
    NXP_ATTR_RTT_NUM_CONFIG,
    NXP_ATTR_RTT_CONFIG,
    NXP_ATTR_RTT_DEVICE_ADDR,
    NXP_ATTR_RTT_RESULT_COMPLETE,
    NXP_ATTR_RTT_RESULT_NUM,
    NXP_ATTR_RTT_RESULT_FULL,
    NXP_ATTR_RTT_CHANNEL_INFO,
    NXP_ATTR_RTT_MAX_DUR_SEC,
    NXP_ATTR_RTT_PREAMBLE,
    NXP_ATTR_RTT_LCI_INFO,
    NXP_ATTR_RTT_LCR_INFO,
#if PLATFORM_SDK_VERSION >= 34
    NXP_ATTR_RTT_CAPA_V3,
    NXP_ATTR_RTT_CONFIG_V3,
    NXP_ATTR_RTT_RESULT_V3,
#endif /* PLATFORM_SDK_VERSION >= 34 */

    /* keep last */
    NXP_ATTR_RTT_AFTER_LAST,
    NXP_ATTR_RTT_MAX =
    NXP_ATTR_RTT_AFTER_LAST
} RTT_ATTRIBUTE;

typedef enum {
    RTT_SET_LCI,
    RTT_SET_LCR,
} ConfigureType;

#define DOT11_MEASURE_TYPE_LCI          8   /* d11 measurement LCI type */
#define DOT11_MEASURE_TYPE_CIVICLOC     11  /* d11 measurement location civic */

class GetRttCapa :public WifiCommand
{
private:
    wifi_rtt_capabilities    *Capa;
#if PLATFORM_SDK_VERSION >= 34
    wifi_rtt_capabilities_v3 *CapaV3;
#endif /* PLATFORM_SDK_VERSION >= 34 */
    int version;

public:
    // Constructor for v1
    GetRttCapa(wifi_interface_handle iface, wifi_rtt_capabilities *capabilities)
        : WifiCommand("GetRttCapa", iface, 0)
    {
        Capa    = capabilities;
#if PLATFORM_SDK_VERSION >= 34
        CapaV3  = NULL;
#endif /* PLATFORM_SDK_VERSION >= 34 */
        version = 1;
    }

#if PLATFORM_SDK_VERSION >= 34
    // Constructor for v3 (11az support)
    GetRttCapa(wifi_interface_handle iface, wifi_rtt_capabilities_v3 *capabilities)
        : WifiCommand("GetRttCapa", iface, 0)
    {
        Capa    = NULL;
        CapaV3  = capabilities;
        version = 3;
    }
#endif /* PLATFORM_SDK_VERSION >= 34 */

    virtual int create() {
        int ret = 0;
#if PLATFORM_SDK_VERSION >= 34
        int subcmd = (version == 3) ? NXP_SUBCMD_RTT_GET_CAPA_V3 : NXP_SUBCMD_RTT_GET_CAPA;
#else
        int subcmd = NXP_SUBCMD_RTT_GET_CAPA;
#endif /* PLATFORM_SDK_VERSION >= 34 */
        ret = mMsg.create(MARVELL_OUI, subcmd);
        if (ret < 0) {
            ALOGE("Failed to create message to get RTT capabilities (v%d) - %d", version, ret);
            return ret;
        }
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply) {
        if (reply.get_cmd() != NL80211_CMD_VENDOR) {
            ALOGE("Ignoring reply with cmd = %d\n", reply.get_cmd());
            return NL_SKIP;
        }

        nlattr *tb = (nlattr*)(reply.get_data(NL80211_ATTR_VENDOR_DATA));
        int len = reply.get_vendor_data_len();
        if (tb == NULL || len == 0) {
            ALOGE("ERROR! No data in command response\n");
            return NL_SKIP;
        }

        struct nlattr *tb_vendor[NXP_ATTR_RTT_MAX];
        nla_parse(tb_vendor, (NXP_ATTR_RTT_MAX - 1), tb, len, NULL);

#if PLATFORM_SDK_VERSION >= 34
        if (version == 3) {
            if (!tb_vendor[NXP_ATTR_RTT_CAPA_V3]) {
                ALOGE("NXP_ATTR_RTT_CAPA_V3 not found");
                return WIFI_ERROR_INVALID_ARGS;
            }
            memcpy(CapaV3, (wifi_rtt_capabilities_v3 *)nla_data(tb_vendor[NXP_ATTR_RTT_CAPA_V3]),
                   sizeof(wifi_rtt_capabilities_v3));
        } else
#endif /* PLATFORM_SDK_VERSION >= 34 */
        {
            if (!tb_vendor[NXP_ATTR_RTT_CAPA]) {
                ALOGE("NXP_ATTR_RTT_CAPA not found");
                return WIFI_ERROR_INVALID_ARGS;
            }
            memcpy(Capa, (wifi_rtt_capabilities *)nla_data(tb_vendor[NXP_ATTR_RTT_CAPA]),
                   sizeof(wifi_rtt_capabilities));
        }
        return NL_OK;
    }
};


class RttRangeControl : public WifiCommand
{
private:
    unsigned numConfig;
    int mCompleted;
    int Index;
    int totalCnt;
    int version;                                        // 1 = legacy, 3 = 11az v3
    static const int MAX_RESULTS = 1024;
    wifi_rtt_result    *rttResults[MAX_RESULTS];        // v1 results
    wifi_rtt_config    *rttConfig;                      // v1 config
    wifi_rtt_event_handler    Handler;                  // v1 callback
#if PLATFORM_SDK_VERSION >= 34
    wifi_rtt_result_v3 *rttResultsV3[MAX_RESULTS];      // v3 results
    wifi_rtt_config_v3 *rttConfigV3;                    // v3 config
    wifi_rtt_event_handler_v3 HandlerV3;                // v3 callback
#endif /* PLATFORM_SDK_VERSION >= 34 */
    wifi_interface_handle mIface;

public:
    // v1 constructor
    RttRangeControl(wifi_interface_handle iface, int id, unsigned num_rtt_config,
                    wifi_rtt_config rtt_config[], wifi_rtt_event_handler handler)
    : WifiCommand("RttRangeControl", iface, id)
    {
        numConfig   = num_rtt_config;
        rttConfig   = rtt_config;
        Handler     = handler;
        version     = 1;
        memset(rttResults,   0, sizeof(wifi_rtt_result *)    * MAX_RESULTS);
#if PLATFORM_SDK_VERSION >= 34
        rttConfigV3 = NULL;
        HandlerV3.on_rtt_results_v3 = NULL;
        memset(rttResultsV3, 0, sizeof(wifi_rtt_result_v3 *) * MAX_RESULTS);
#endif /* PLATFORM_SDK_VERSION >= 34 */
        Index = 0;
        mCompleted = 0;
        totalCnt = 0;
        mIface = iface;
    }

#if PLATFORM_SDK_VERSION >= 34
    // v3 constructor (11az support)
    RttRangeControl(wifi_interface_handle iface, int id, unsigned num_rtt_config,
                    wifi_rtt_config_v3 rtt_config_v3[], wifi_rtt_event_handler_v3 handler)
    : WifiCommand("RttRangeControl", iface, id)
    {
        numConfig   = num_rtt_config;
        rttConfig   = NULL;
        rttConfigV3 = rtt_config_v3;
        HandlerV3   = handler;
        Handler.on_rtt_results = NULL;
        version     = 3;
        memset(rttResults,   0, sizeof(wifi_rtt_result *)    * MAX_RESULTS);
        memset(rttResultsV3, 0, sizeof(wifi_rtt_result_v3 *) * MAX_RESULTS);
        Index = 0;
        mCompleted = 0;
        totalCnt = 0;
        mIface = iface;
    }
#endif /* PLATFORM_SDK_VERSION >= 34 */

    // Cancel constructor
    RttRangeControl(wifi_interface_handle iface, int id)
    : WifiCommand("RttRangeControl", iface, id)
    {
        numConfig   = 0;
        rttConfig   = NULL;
        version     = 1;
        memset(rttResults,   0, sizeof(wifi_rtt_result *)    * MAX_RESULTS);
        Handler.on_rtt_results      = NULL;
#if PLATFORM_SDK_VERSION >= 34
        rttConfigV3 = NULL;
        memset(rttResultsV3, 0, sizeof(wifi_rtt_result_v3 *) * MAX_RESULTS);
        HandlerV3.on_rtt_results_v3 = NULL;
#endif /* PLATFORM_SDK_VERSION >= 34 */
        Index = 0;
        mCompleted = 0;
        totalCnt = 0;
        mIface = iface;
    }

    int createSetupRequest(WifiRequest& request) {
        int result = 0;
#if PLATFORM_SDK_VERSION >= 34
        int subcmd = (version == 3) ? NXP_SUBCMD_RTT_RANGE_REQUEST_V3
                                    : NXP_SUBCMD_RTT_RANGE_REQUEST;
#else
        int subcmd = NXP_SUBCMD_RTT_RANGE_REQUEST;
#endif /* PLATFORM_SDK_VERSION >= 34 */
        result = request.create(MARVELL_OUI, subcmd);
        if (result < 0) {
            ALOGE("Failed to create message to request RTT range (v%d) - %d", version, result);
            return result;
        }

        nlattr *data = request.attr_start(NL80211_ATTR_VENDOR_DATA);
        result = request.put_u8(NXP_ATTR_RTT_NUM_CONFIG, numConfig);
        if (result < 0) {
            ALOGE("Failed to put num of rtt params\n");
            return result;
        }

#if PLATFORM_SDK_VERSION >= 34
        if (version == 3) {
            unsigned len = numConfig * sizeof(wifi_rtt_config_v3);
            result = request.put(NXP_ATTR_RTT_CONFIG_V3, rttConfigV3, len);
            if (result < 0) {
                ALOGE("Failed to put rtt v3 params\n");
                return result;
            }
        } else
#endif /* PLATFORM_SDK_VERSION >= 34 */
        {
            unsigned len = numConfig * sizeof(wifi_rtt_config);
            result = request.put(NXP_ATTR_RTT_CONFIG, rttConfig, len);
            if (result < 0) {
                ALOGE("Failed to put rtt params\n");
                return result;
            }
        }
        request.attr_end(data);
        return WIFI_SUCCESS;
    }

    int createTeardownRequest(WifiRequest& request, unsigned num_devices, mac_addr *addr) {
        int result = 0;
        result = request.create(MARVELL_OUI, NXP_SUBCMD_RTT_RANGE_CANCEL);
        if (result < 0) {
            ALOGE("Failed to create message to cancel RTT range");
            return result;
        }

        nlattr *data = request.attr_start(NL80211_ATTR_VENDOR_DATA);
        result = request.put_u8(NXP_ATTR_RTT_NUM_CONFIG, num_devices);
        if(result < 0)
            return result;
        result = request.put_addr(NXP_ATTR_RTT_DEVICE_ADDR, *addr);
        if(result < 0)
            return result;
        request.attr_end(data);
        return WIFI_SUCCESS;
    }

    int start() {
        WifiRequest request(familyId(), ifaceId());
        int result = createSetupRequest(request);
        if (result != WIFI_SUCCESS) {
            ALOGE("failed to create setup request; result = %d", result);
            return result;
        }

        result = requestResponse(request);
        if (result != WIFI_SUCCESS) {
            ALOGE("failed to configure RTT setup; result = %d", result);
            return result;
        }

        result = registerVendorHandler(MARVELL_OUI, NXP_EVENT_RTT_RANGE_RESULT);
        if (result < 0) {
            ALOGE("Failed to register handler");
            unregisterVendorHandler(MARVELL_OUI, NXP_EVENT_RTT_RANGE_RESULT);
            return result;
        }

        return WIFI_SUCCESS;
    }

    int cancel_specific(unsigned num_devices, mac_addr addr[]) {
        WifiRequest request(familyId(), ifaceId());
        int result = createTeardownRequest(request, num_devices, addr);
        if (result != WIFI_SUCCESS) {
            ALOGE("failed to create stop request; result = %d", result);
            return result;
        } else {
            result = requestResponse(request);
            if (result != WIFI_SUCCESS) {
                ALOGE("failed to stop RTT; result = %d", result);
                return result;
            }
        }
        unregisterVendorHandler(MARVELL_OUI, NXP_EVENT_RTT_RANGE_RESULT);
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply) {
        /* Nothing to do on response! */
        return NL_SKIP;
    }

    virtual int handleEvent(WifiEvent& event) {
        u8 *data = NULL;
        u8 *pHead = NULL;
        u8 *pEnd = NULL;
        int result_cnt = 0;

        nlattr *vendor_data = (nlattr*)(event.get_attribute(NL80211_ATTR_VENDOR_DATA));
        int len = event.get_vendor_data_len();
        int event_id = event.get_vendor_subcmd();

        if (event_id != NXP_EVENT_RTT_RANGE_RESULT) {
            ALOGD("Error! Unknown event received, event_id: %d",
                    NXP_EVENT_RTT_RANGE_RESULT);
            return NL_SKIP;
        }

        if (vendor_data == NULL || len == 0) {
            ALOGE("Error! No rtt results found");
            return NL_SKIP;
        }

        for (nl_iterator it(vendor_data); it.has_next(); it.next()) {
            if (it.get_type() == NXP_ATTR_RTT_RESULT_COMPLETE) {
                /* 1: result event is complete  0: result event is not complete */
                mCompleted = it.get_u32();
                ALOGV("retrieved completed flag : %d\n", mCompleted);
            } else if (it.get_type() == NXP_ATTR_RTT_RESULT_NUM) {
                result_cnt = it.get_u32();
                ALOGV("Number of RTT results: %d\n", result_cnt);
            } else if (it.get_type() == NXP_ATTR_RTT_RESULT_FULL) {
                unsigned long result_len = it.get_len();
                data  = (u8 *)(it.get_data());
                pHead = data;
                pEnd  = data + result_len;

                if (version != 1) {
			ALOGE("RTT_RESULT received for RTT version %d", version);
		}
                /*  v1 result parsing */
                if(result_len < RTT_RESULT_SIZE){
                    ALOGE("Event buffer size is too small\n");
                    return NL_SKIP;
                } else {
                    rttResults[Index] = (wifi_rtt_result *)malloc(RTT_RESULT_SIZE);
                    memset(rttResults[Index], 0, RTT_RESULT_SIZE);
                    memcpy(rttResults[Index], data, RTT_RESULT_SIZE);
                    rttResults[Index]->LCI = NULL;
                    rttResults[Index]->LCR = NULL;
                    data += RTT_RESULT_SIZE;
                    while(data < pEnd){
                        u8 *type = data;
                        u8 *element_len = data;
                        element_len += 1;
                        type += 4;
                        switch(*type){
                            case DOT11_MEASURE_TYPE_LCI:
                            {
                                rttResults[Index]->LCI = (wifi_information_element *)data;
                                data += (*element_len + 2);
                                break;
                            }
                            case DOT11_MEASURE_TYPE_CIVICLOC:
                            {
                                rttResults[Index]->LCR = (wifi_information_element *)data;
                                data += (*element_len + 2);
                                break;
                            }
                            default:
                            {
                                ALOGE("Unknow attribute data\n");
                                return NL_SKIP;
                            }
                        }
                    }
                    Index++;
		}
#if PLATFORM_SDK_VERSION >= 34
            } else if (it.get_type() == NXP_ATTR_RTT_RESULT_V3) {
                unsigned long result_len = it.get_len();
                data  = (u8 *)(it.get_data());
                pHead = data;
                pEnd  = data + result_len;

                if (version != 3) {
			ALOGE("RTT_RESULT_V3 received for RTT version %d", version);
		}
                /*  v3 result parsing */
                if (result_len < sizeof(wifi_rtt_result_v3)) {
                    ALOGE("Event buffer size is too small for v3 result\n");
                    return NL_SKIP;
                }
                rttResultsV3[Index] = (wifi_rtt_result_v3 *)malloc(sizeof(wifi_rtt_result_v3));
                if (!rttResultsV3[Index]) {
                    ALOGE("Failed to allocate memory for rtt result v3\n");
                    return NL_SKIP;
                }
                memset(rttResultsV3[Index], 0, sizeof(wifi_rtt_result_v3));
                memcpy(rttResultsV3[Index], data, sizeof(wifi_rtt_result_v3));
                /* Clear LCI/LCR pointers inside the embedded legacy result */
                rttResultsV3[Index]->rtt_result.rtt_result.LCI = NULL;
                rttResultsV3[Index]->rtt_result.rtt_result.LCR = NULL;
                /* Driver does not send optional LCI/LCR in RTT_RESULT,
                 * hence skip parsing these TLV.
                 * If required, support needs to added at both driver and vhal side.
                 */
                Index++;
#endif /* PLATFORM_SDK_VERSION >= 34 */
            }
        }

        totalCnt = Index;
        if (mCompleted) {
            unregisterVendorHandler(MARVELL_OUI, NXP_EVENT_RTT_RANGE_RESULT);

#if PLATFORM_SDK_VERSION >= 34
            if (version == 3) {
                if (HandlerV3.on_rtt_results_v3) {
                    (HandlerV3.on_rtt_results_v3)(id(), totalCnt, rttResultsV3);
                }
                for (int n = 0; n < totalCnt; n++) {
                    wifi_rtt_result    *r  = &rttResultsV3[n]->rtt_result.rtt_result;
                    wifi_rtt_result_v2 *r2 = &rttResultsV3[n]->rtt_result;
                    ALOGV("RTT v3 result[%d]: Addr " FULL_MACSTR
                          ", burst_num = %02x, measurement_num = %02x,"
                          " success_num = %02x, number_per_burst_peer = %02x, status = %02x,"
                          " retry_after_duration = %02x, type = %02x, rssi = %02x, rssi_spread = %02x,"
                          " rtt = %ld, rtt_sd = %ld, rtt_spread = %ld,"
                          " distance_mm = %02x, distance_sd_mm = %02x, distance_spread_mm = %02x,"
                          " ts = %ld, burst_duration = %02x, negotiated_burst_num = %02x,"
                          " frequency = %d, packet_bw = %d,"
                          " i2r_tx_ltf_repetition_count = %d, r2i_tx_ltf_repetition_count = %d,"
                          " ntb_min_measurement_time = %llu, ntb_max_measurement_time = %llu,"
                          " num_tx_sts = %d, num_rx_sts = %d",
                          n, FULL_MAC2STR(r->addr),
                          r->burst_num, r->measurement_number,
                          r->success_number, r->number_per_burst_peer,
                          r->status, r->retry_after_duration, r->type,
                          r->rssi, r->rssi_spread,
                          r->rtt, r->rtt_sd, r->rtt_spread,
                          r->distance_mm, r->distance_sd_mm, r->distance_spread_mm,
                          r->ts, r->burst_duration, r->negotiated_burst_num,
                          r2->frequency, r2->packet_bw,
                          rttResultsV3[n]->i2r_tx_ltf_repetition_count,
                          rttResultsV3[n]->r2i_tx_ltf_repetition_count,
                          (unsigned long long)rttResultsV3[n]->ntb_min_measurement_time,
                          (unsigned long long)rttResultsV3[n]->ntb_max_measurement_time,
                          rttResultsV3[n]->num_tx_sts,
                          rttResultsV3[n]->num_rx_sts);
                    if (r->LCI) {
                        ALOGV("lci_id = %d\tlci_len = %d\n", r->LCI->id, r->LCI->len);
                        ALOGV("data :\n");
                        for (int lci_index = 0; lci_index < r->LCI->len; lci_index++)
                            ALOGV("%02x ", r->LCI->data[lci_index]);
                    }
                    if (r->LCR) {
                        ALOGV("lcr_id = %d\tlcr_len = %d\n", r->LCR->id, r->LCR->len);
                        for (int lcr_index = 0; lcr_index < r->LCR->len; lcr_index++)
                            ALOGV("%02x ", r->LCR->data[lcr_index]);
                    }
                }
                for (int m = 0; m < totalCnt; m++) {
                    free(rttResultsV3[m]);
                    rttResultsV3[m] = NULL;
                }
            } else
#endif /* PLATFORM_SDK_VERSION >= 34 */
            {
                if (Handler.on_rtt_results) {
                    (Handler.on_rtt_results)(id(), totalCnt, rttResults);
                }
                for (int n = 0; n < totalCnt; n++) {
                    ALOGV("RTT result[%d]: Addr " FULL_MACSTR ", burst_num = %02x, measurement_num = %02x, "
                          "success_num = %02x, number_per_burst_peer = %02x, status = %02x, "
                          "retry_after_duration = %02x, type = %02x, rssi = %02x, rssi_spread = %02x, "
                          "rtt = %ld, rtt_sd = %ld, rtt_spread = %ld, distance_mm = %02x, distance_sd_mm = %02x,"
                          "distance_spread_mm = %02x, ts = %ld, burst_duration = %02x, "
                          "negotiated_burst_num = %02x", n, FULL_MAC2STR(rttResults[n]->addr),
                           rttResults[n]->burst_num, rttResults[n]->measurement_number,
                           rttResults[n]->success_number, rttResults[n]->number_per_burst_peer,
                           rttResults[n]->status, rttResults[n]->retry_after_duration, rttResults[n]->type,
                           rttResults[n]->rssi, rttResults[n]->rssi_spread, rttResults[n]->rtt,
                           rttResults[n]->rtt_sd, rttResults[n]->rtt_spread, rttResults[n]->distance_mm,
                           rttResults[n]->distance_sd_mm, rttResults[n]->distance_spread_mm,
                           rttResults[n]->ts, rttResults[n]->burst_duration,
                           rttResults[n]->negotiated_burst_num);
                    if (rttResults[n]->LCI) {
                        ALOGV("lci_id = %d\tlci_len = %d\n", rttResults[n]->LCI->id, rttResults[n]->LCI->len);
                        ALOGV("data :\n");
                        for (int lci_index = 0; lci_index < rttResults[n]->LCI->len; lci_index++)
                            ALOGV("%02x ", rttResults[n]->LCI->data[lci_index]);
                    }
                    if (rttResults[n]->LCR) {
                        ALOGV("lcr_id = %d\tlcr_len = %d\n", rttResults[n]->LCR->id, rttResults[n]->LCR->len);
                        for (int lcr_index = 0; lcr_index < rttResults[n]->LCR->len; lcr_index++)
                            ALOGV("%02x ", rttResults[n]->LCR->data[lcr_index]);
                    }
                }
                for (int m = 0; m < totalCnt; m++) {
                    free(rttResults[m]);
                    rttResults[m] = NULL;
                }
            }

            totalCnt = Index = 0;
            WifiCommand *cmd = wifi_unregister_cmd(wifiHandle(), id());
            if (cmd)
                cmd->releaseRef();
        }
        return NL_SKIP;
    }
};

class GetRttResponderInfo :public WifiCommand
{
private:
    wifi_rtt_responder *responderInfo;

public:
    GetRttResponderInfo (wifi_interface_handle iface, wifi_rtt_responder *responder_info)
    : WifiCommand("GetRttResponderInfo", iface, 0)
    {
        responderInfo = responder_info;
        memset(responderInfo, 0, sizeof(wifi_rtt_responder));
    }
    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_RTT_GET_RESPONDER_INFO);
        if (ret < 0) {
            ALOGE("Failed to create message to get responder info\n");
            return ret;
        }
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply) {
        if (reply.get_cmd() != NL80211_CMD_VENDOR) {
            ALOGE("Ignoring reply with cmd = %d", reply.get_cmd());
            return NL_SKIP;
        }
        nlattr *tb = (nlattr*)(reply.get_data(NL80211_ATTR_VENDOR_DATA));
        int len = reply.get_vendor_data_len();
        if(tb == NULL || len == 0){
            ALOGE("ERROR\n");
            return NL_SKIP;
        }
        struct nlattr *tb_vendor[NXP_ATTR_RTT_MAX];
        nla_parse(tb_vendor, (NXP_ATTR_RTT_MAX - 1), tb, len, NULL);
        if (!tb_vendor[NXP_ATTR_RTT_CHANNEL_INFO]){
            ALOGE("NXP_ATTR_RTT_CHANNEL_INFO not found");
            return WIFI_ERROR_INVALID_ARGS;
        }
        memcpy(&(responderInfo->channel),(wifi_channel_info *)nla_data(tb_vendor[NXP_ATTR_RTT_CHANNEL_INFO]), 
               sizeof(wifi_channel_info));
        if (!tb_vendor[NXP_ATTR_RTT_PREAMBLE]){
            ALOGE("NXP_ATTR_RTT_PREAMBLE not found");
            return WIFI_ERROR_INVALID_ARGS;
        }
        memcpy(&(responderInfo->preamble), (wifi_rtt_preamble *)nla_data(tb_vendor[NXP_ATTR_RTT_PREAMBLE]),
                sizeof(wifi_rtt_preamble));
        ALOGV("channel width = %d\n", responderInfo->channel.width);
        ALOGV("center freq = %d\n", responderInfo->channel.center_freq);
        ALOGV("preamble = %d\n", responderInfo->preamble);
        return NL_OK;
    }
};


/* API to request RTT measurement */
wifi_error wifi_rtt_range_request(wifi_request_id id, wifi_interface_handle iface,
                                       unsigned num_rtt_config, wifi_rtt_config rtt_config[], 
                                       wifi_rtt_event_handler handler)
{
    int ret = 0;
    wifi_handle handle = getWifiHandle(iface);
    RttRangeControl *RangeReq = new RttRangeControl(iface, id, num_rtt_config, 
                                                     rtt_config, handler);
    wifi_register_cmd(handle, id, RangeReq);
    ret = RangeReq->start();
    return (wifi_error) ret;
}

/* API to cancel RTT measurements */
wifi_error wifi_rtt_range_cancel(wifi_request_id id,  wifi_interface_handle iface,
                                      unsigned num_devices, mac_addr *addr)
{
    RttRangeControl *RangeCancel = new RttRangeControl(iface, id);
    if (RangeCancel) {
        RangeCancel->cancel_specific(num_devices, addr);
        RangeCancel->releaseRef();
        return WIFI_SUCCESS;
    }
    return WIFI_ERROR_INVALID_ARGS;
}

#if PLATFORM_SDK_VERSION >= 34
/* v3 API to request RTT measurement (11az support) */
wifi_error wifi_rtt_range_request_v3(wifi_request_id id,
                                     wifi_interface_handle iface,
                                     unsigned num_rtt_config,
                                     wifi_rtt_config_v3 rtt_config_v3[],
                                     wifi_rtt_event_handler_v3 handler)
{
    wifi_handle handle = getWifiHandle(iface);
    RttRangeControl *RangeReq = new RttRangeControl(iface, id, num_rtt_config,
                                                    rtt_config_v3, handler);
    wifi_register_cmd(handle, id, RangeReq);
    int ret = RangeReq->start();
    return (wifi_error) ret;
}
#endif /* PLATFORM_SDK_VERSION >= 34 */

/* API to get RTT capabilities */
wifi_error wifi_get_rtt_capabilities(wifi_interface_handle iface,
                                        wifi_rtt_capabilities *capabilities)
{
    int ret = 0;
    GetRttCapa RttCapa(iface, capabilities);
    ret = RttCapa.requestResponse();
    ALOGV("wifi_get_rtt_capabilities: capabilities->rtt_one_sided_supported: %d, "
          "capabilities->rtt_ftm_supported: %d, capabilities->lci_support: %d, capabilities->lcr_support: %d "
	  "capabilities->preamble_support: %d, capabilities->bw_support: %d, "
          "capabilities->responder_supported: %d, capabilities->mc_version: %d",
           capabilities->rtt_one_sided_supported, capabilities->rtt_ftm_supported, capabilities->lci_support,
           capabilities->lcr_support, capabilities->preamble_support, capabilities->bw_support,
           capabilities->responder_supported, capabilities->mc_version);
    return (wifi_error) ret;
}

#if PLATFORM_SDK_VERSION >= 34
/* API to get RTT capabilities v3 (11az support) */
wifi_error wifi_get_rtt_capabilities_v3(wifi_interface_handle iface,
                                        wifi_rtt_capabilities_v3 *capabilities)
{
    int ret = 0;
    GetRttCapa RttCapa(iface, capabilities);
    ret = RttCapa.requestResponse();
    ALOGV("wifi_get_rtt_capabilities_v3: "
          "rtt_one_sided_supported: %d, rtt_ftm_supported: %d, lci_support: %d, lcr_support: %d, "
          "preamble_support: %d, bw_support: %d, responder_supported: %d, mc_version: %d, "
          "az_preamble_support: %d, az_bw_support: %d, "
          "ntb_initiator_supported: %d, ntb_responder_supported: %d",
           capabilities->rtt_capab.rtt_one_sided_supported,
           capabilities->rtt_capab.rtt_ftm_supported,
           capabilities->rtt_capab.lci_support,
           capabilities->rtt_capab.lcr_support,
           capabilities->rtt_capab.preamble_support,
           capabilities->rtt_capab.bw_support,
           capabilities->rtt_capab.responder_supported,
           capabilities->rtt_capab.mc_version,
           capabilities->az_preamble_support,
           capabilities->az_bw_support,
           capabilities->ntb_initiator_supported,
           capabilities->ntb_responder_supported);
    return (wifi_error) ret;
}
#endif /* PLATFORM_SDK_VERSION >= 34 */

/* API to get RTT responder info */
wifi_error wifi_rtt_get_responder_info(wifi_interface_handle iface, 
                                             wifi_rtt_responder *responder_info)
{
    int ret = 0;
    GetRttResponderInfo Info(iface, responder_info);
    ret = Info.requestResponse();
    return (wifi_error) ret;
}

class RttEnableResponder : public WifiCommand
{
private:
    wifi_channel_info channelHint;
    unsigned maxDurSec;
    wifi_rtt_responder * responderInfo;

public:
    RttEnableResponder(wifi_request_id id, wifi_interface_handle iface, 
                             wifi_channel_info channel_hint, unsigned max_duration_seconds,
                              wifi_rtt_responder *responder_info)
    : WifiCommand("RttEnableResponder", iface, id)
    {
        channelHint = channel_hint;
        maxDurSec = max_duration_seconds;
        responderInfo = responder_info;
        memset(responderInfo, 0, sizeof(wifi_rtt_responder));
    }

    virtual int create() {
        int result = 0;
        result = mMsg.create(MARVELL_OUI, NXP_SUBCMD_RTT_ENABLE_RESPONDER);
        if (result < 0) {
            ALOGE("Failed to create message to enable RTT responder");
            return result;
        }

        nlattr *data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
        result = mMsg.put(NXP_ATTR_RTT_CHANNEL_INFO, &channelHint, sizeof(wifi_channel_info));
        if (result < 0) {
            ALOGE("Failed to set channel hint\n");
            return result;
        }

        result = mMsg.put_u32(NXP_ATTR_RTT_MAX_DUR_SEC, maxDurSec);
        if(result < 0) {
            ALOGE("Failed to set max duration seconds\n");
            return result;
        }
        mMsg.attr_end(data);
        return WIFI_SUCCESS;
    }
    virtual int handleResponse(WifiEvent& reply){

        if (reply.get_cmd() != NL80211_CMD_VENDOR) {
            ALOGE("Ignoring reply with cmd = %d", reply.get_cmd());
            return NL_SKIP;
        }

        nlattr *tb = (nlattr*)(reply.get_data(NL80211_ATTR_VENDOR_DATA));
        int len = reply.get_vendor_data_len();
        if(tb == NULL || len == 0){
            ALOGE("ERROR! No data in command response\n");
            return NL_SKIP;
        }

        struct nlattr *tb_vendor[NXP_ATTR_RTT_MAX];
        int status = WIFI_ERROR_NONE;
        nla_parse(tb_vendor, (NXP_ATTR_RTT_MAX - 1), tb, len, NULL);
        if(!tb_vendor[NXP_ATTR_RTT_CHANNEL_INFO]){
            ALOGE("NXP_ATTR_RTT_CHANNEL not found");
            status = WIFI_ERROR_INVALID_ARGS;
            return status;
        }
        memcpy(&(responderInfo->channel), (wifi_channel_info *)nla_data(tb_vendor[NXP_ATTR_RTT_CHANNEL_INFO]),
                sizeof(wifi_channel_info));
        if(!tb_vendor[NXP_ATTR_RTT_PREAMBLE]){
            ALOGE("NXP_ATTR_RTT_PREAMBLE not found");
            status = WIFI_ERROR_INVALID_ARGS;
            return status;
        }
        memcpy(&(responderInfo->preamble), (wifi_rtt_preamble *)nla_data(tb_vendor[NXP_ATTR_RTT_PREAMBLE]),
                sizeof(wifi_rtt_preamble));
        return NL_OK;
    }
};

/** 
* Enable RTT responder mode.
* channel_hint - hint of the channel information where RTT responder should be enabled on.
* max_duration_seconds - timeout of responder mode.
* channel_used - channel used for RTT responder, NULL if responder is not enabled.
*/
wifi_error wifi_enable_responder(wifi_request_id id, wifi_interface_handle iface,
                                       wifi_channel_info channel_hint, 
                                       unsigned max_duration_seconds,
                                       wifi_rtt_responder *responder_info)
{
    int ret = 0;
    RttEnableResponder Responder(id, iface, channel_hint, max_duration_seconds,
                                 responder_info);
    ret = Responder.requestResponse();
    return (wifi_error)ret;
}

class RttDisableResponder : public WifiCommand
{
public:
    RttDisableResponder(wifi_request_id id, wifi_interface_handle iface)
    : WifiCommand("RttDisableResponder", iface, id)
    { }

    virtual int create(){
        int result = 0;
        result = mMsg.create(MARVELL_OUI, NXP_SUBCMD_RTT_DISABLE_RESPONDER);
        if (result < 0) {
            ALOGE("Failed to create message to disable rtt responder");
            return result;
        }
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply){
        /* Nothing to do in response! */
        return NL_SKIP;
    }
};

/* Disable RTT responder mode */
wifi_error wifi_disable_responder(wifi_request_id id, wifi_interface_handle iface)
{
    int ret = 0;
    RttDisableResponder Responder(id, iface);
    ret = Responder.requestResponse();
    return (wifi_error)ret;
}

class RttSetCommand : public WifiCommand
{
private:
    wifi_lci_information *LCI;
    wifi_lcr_information *LCR;
    ConfigureType Config;

public:
    RttSetCommand(wifi_request_id id, wifi_interface_handle iface, 
                         wifi_lci_information *lci, ConfigureType cmdType)
    : WifiCommand("RttSetCommand", iface, id)
    {
        LCI = lci;
        LCR = NULL;
        Config = cmdType;
    }

    RttSetCommand(wifi_request_id id, wifi_interface_handle iface,
                         wifi_lcr_information *lcr, ConfigureType cmdType)
    : WifiCommand("RttSetCommand", iface, id)
    {
        LCI = NULL;
        LCR = lcr;
        Config = cmdType;
    }

    virtual int create(){
        int result = 0;
        switch(Config){
            case RTT_SET_LCI:
            {
                result = mMsg.create(MARVELL_OUI, NXP_SUBCMD_RTT_SET_LCI);
                if (result != WIFI_SUCCESS) {
                    ALOGE("Failed to create message to set LCI - %d", result);
                    return result;
                }
                
                nlattr *data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
                result = mMsg.put(NXP_ATTR_RTT_LCI_INFO, LCI, sizeof(wifi_lci_information));
                if (result < 0) {
                    ALOGE("Failed to set channel hint\n");
                    return result;
                }
                mMsg.attr_end(data);
                break;
            }
            case RTT_SET_LCR:
            {
                result = mMsg.create(MARVELL_OUI, NXP_SUBCMD_RTT_SET_LCR);
                if (result != WIFI_SUCCESS) {
                    ALOGE("Failed to create message to set LCR - %d", result);
                    return result;
                }
                nlattr *data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
                result = mMsg.put(NXP_ATTR_RTT_LCR_INFO, LCR, sizeof(wifi_lcr_information));
                if (result < 0) {
                    ALOGE("Failed to set channel hint\n");
                    return result;
                }
                mMsg.attr_end(data);
                break;
            }
            default:
                ALOGE("Unknow command");
                return WIFI_ERROR_UNKNOWN;
        }
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply){
        /* Nothing to do in response! */
        return NL_SKIP;
    }
};

/* API to configure the LCI */
wifi_error wifi_set_lci(wifi_request_id id, wifi_interface_handle iface, 
                          wifi_lci_information *lci)
{
    int ret = 0;
    RttSetCommand SetLci(id, iface, lci, RTT_SET_LCI);
    ret = SetLci.requestResponse();
    return (wifi_error)ret;
}

/* API to configure the LCR */
wifi_error wifi_set_lcr(wifi_request_id id, wifi_interface_handle iface, 
                          wifi_lcr_information *lcr)
{
    int ret = 0;
    RttSetCommand SetLcr(id, iface, lcr, RTT_SET_LCR);
    ret = SetLcr.requestResponse();
    return (wifi_error) ret;
}

