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

#if defined(CSI_SUPPORT)
extern "C" {
#include "event.h"
#include "wls_api.h"
#include "wls_structure_defs.h"
}
// CSI configuration - managed by VHAL
wls_csi_cfg_t g_vhal_csi_cfg;
bool g_csi_initialized = false;
#endif  //CSI_SUPPORT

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

    /* keep last */
    NXP_ATTR_RTT_AFTER_LAST,
    NXP_ATTR_RTT_MAX =
    NXP_ATTR_RTT_AFTER_LAST
} RTT_ATTRIBUTE;

#if defined(CSI_SUPPORT)
enum attr_csi {
    ATTR_CSI_INVALID = 0,
    ATTR_CSI_CONFIG,
    ATTR_CSI_MAX,
};
#endif

typedef enum {
    RTT_SET_LCI,
    RTT_SET_LCR,
} ConfigureType;

#define DOT11_MEASURE_TYPE_LCI          8   /* d11 measurement LCI type */
#define DOT11_MEASURE_TYPE_CIVICLOC     11  /* d11 measurement location civic */

class GetRttCapa :public WifiCommand
{
private:
    wifi_rtt_capabilities *Capa;

public:
    GetRttCapa(wifi_interface_handle iface, wifi_rtt_capabilities *capabilities)
        : WifiCommand("GetRttCapa", iface, 0)
    {
        Capa = capabilities;
    }

    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_RTT_GET_CAPA);
        if (ret < 0) {
            ALOGE("Failed to create message to get RTT capabilities - %d", ret);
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
        if(tb == NULL || len == 0){
            ALOGE("ERROR! No data in command response\n");
            return NL_SKIP;
        }
        
        struct nlattr *tb_vendor[NXP_ATTR_RTT_MAX];
        nla_parse(tb_vendor, (NXP_ATTR_RTT_MAX - 1) ,tb, len, NULL);
        if (!tb_vendor[NXP_ATTR_RTT_CAPA]){
            ALOGE("NXP_ATTR_RTT_CAPA not found");
            return WIFI_ERROR_INVALID_ARGS;
        }
        memcpy(Capa, (wifi_rtt_capabilities *)nla_data(tb_vendor[NXP_ATTR_RTT_CAPA]),
                sizeof(wifi_rtt_capabilities));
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
    static const int MAX_RESULTS = 1024;
    wifi_rtt_result *rttResults[MAX_RESULTS];
    wifi_rtt_config *rttConfig;
    wifi_rtt_event_handler Handler;
    wifi_interface_handle mIface;

public:
    RttRangeControl(wifi_interface_handle iface, int id, unsigned num_rtt_config,
                         wifi_rtt_config rtt_config[], wifi_rtt_event_handler handler)
    : WifiCommand("RttRangeControl", iface, id)
    {
        numConfig = num_rtt_config;
        rttConfig = rtt_config;
        Handler = handler;
        memset(rttResults, 0, sizeof(wifi_rtt_result*) * MAX_RESULTS);
        Index = 0;
        mCompleted = 0;
        totalCnt = 0;
        mIface = iface;
    }

    RttRangeControl(wifi_interface_handle iface, int id)
    : WifiCommand("RttRangeControl", iface, id)
    {
        Index = 0;
        mCompleted = 0;
        totalCnt = 0;
        mIface = iface;
        numConfig = 0;
        rttConfig = NULL;
        memset(rttResults, 0, sizeof(wifi_rtt_result*) * MAX_RESULTS);
        Handler.on_rtt_results = NULL;
    }

    int createSetupRequest(WifiRequest& request) {
        int result = 0;
        result = request.create(MARVELL_OUI, NXP_SUBCMD_RTT_RANGE_REQUEST);
        if (result < 0) {
            ALOGE("Failed to create message to request RTT range - %d", result);
            return result;
        }

        nlattr *data = request.attr_start(NL80211_ATTR_VENDOR_DATA);
        result = request.put_u8(NXP_ATTR_RTT_NUM_CONFIG, numConfig);
        if (result < 0) {
            ALOGE("Failed to put num of rtt params\n");
            return result;
        }

        unsigned len = numConfig * sizeof(wifi_rtt_config);
        result = request.put(NXP_ATTR_RTT_CONFIG, rttConfig, len);
        if(result < 0) {
            ALOGE("Failed to put rtt params\n");
            return result;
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

#if defined(CSI_SUPPORT)
        result = registerVendorHandler(MARVELL_OUI, NXP_EVENT_CSI);
        if (result < 0) {
            ALOGE("Failed to register handler for NXP_EVENT_CSI");
            unregisterVendorHandler(MARVELL_OUI, NXP_EVENT_CSI);
            return result;
        }
#endif //CSI_SUPPORT
        result = registerVendorHandler(MARVELL_OUI, NXP_EVENT_RTT_RANGE_RESULT);
        if (result < 0) {
            ALOGE("Failed to register handler");
#if defined(CSI_SUPPORT)
            unregisterVendorHandler(MARVELL_OUI, NXP_EVENT_CSI);
#endif //CSI_SUPPORT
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
#if defined(CSI_SUPPORT)
        unregisterVendorHandler(MARVELL_OUI, NXP_EVENT_CSI);
#endif //CSI_SUPPORT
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


#if defined(CSI_SUPPORT)
        if (event_id == NXP_EVENT_CSI) {
            ALOGV("Received CSI vendor event");
        
            if (vendor_data == NULL || len == 0) {
                ALOGE("Error! No NXP_EVENT_CSI data found");
                return NL_SKIP;
            }

            struct nlattr *tb_vendor[ATTR_CSI_MAX];
            nla_parse(tb_vendor, (ATTR_CSI_MAX - 1), (struct nlattr *)nla_data(vendor_data),
                      nla_len(vendor_data), NULL);
            if (tb_vendor[ATTR_CSI_CONFIG]) {
                u8 *data = (u8 *)nla_data(tb_vendor[ATTR_CSI_CONFIG]);
                int csi_len = nla_len(tb_vendor[ATTR_CSI_CONFIG]);
                handle_csi_event(mIface, data, csi_len);
            } else {
                ALOGE("ATTR_CSI_CONFIG not found");
            }
            return NL_SKIP;
        }
#endif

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
                /* 1: result event is complete  0: resultes event is not complete */
                mCompleted = it.get_u32();
                ALOGV("retrieved completed flag : %d\n", mCompleted);
            } else if (it.get_type() == NXP_ATTR_RTT_RESULT_NUM) {
                result_cnt = it.get_u32();
                ALOGV("Number of RTT results: %d\n", result_cnt);
            } else if(it.get_type() == NXP_ATTR_RTT_RESULT_FULL) {
                unsigned long result_len = 0;

                result_len = it.get_len();
                data = (u8 *)(it.get_data());
                pHead = data;
                pEnd = data;
                pEnd += result_len;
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
                }
                Index ++;
            }
        }
        totalCnt = Index;
        if (mCompleted) {
            unregisterVendorHandler(MARVELL_OUI, NXP_EVENT_RTT_RANGE_RESULT);
            if(Handler.on_rtt_results){
                 (Handler.on_rtt_results)(id(), totalCnt, rttResults);
            }
            for(int n = 0; n < totalCnt; n++){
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
                        rttResults[n]->ts, rttResults[n]->burst_duration, rttResults[n]->negotiated_burst_num);
                 if(rttResults[n]->LCI){
                     ALOGV("lci_id = %d\tlci_len = %d\n", rttResults[n]->LCI->id, rttResults[n]->LCI->len);
                     ALOGV("data :\n");
                     for(int lci_index = 0; lci_index < rttResults[n]->LCI->len; lci_index ++){
                         ALOGV("%02x ", rttResults[n]->LCI->data[lci_index]);
                     }
                 }
                 if(rttResults[n]->LCR){
                     ALOGV("lcr_id = %d\tlcr_len = %d\n", rttResults[n]->LCR->id, rttResults[n]->LCR->len);
                     for (int lcr_index = 0; lcr_index < rttResults[n]->LCR->len; lcr_index ++){
                         ALOGV("%02x ", rttResults[n]->LCR->data[lcr_index]);
                     }
                 }
            }
            for (int m = 0; m < totalCnt; m++) {
                free(rttResults[m]);
                rttResults[m] = NULL;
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

#if defined(CSI_SUPPORT)

/**
 * @brief Initialize CSI configuration
 */
void init_csi_config()
{
    if (!g_csi_initialized) {
        memset(&g_vhal_csi_cfg, 0, sizeof(g_vhal_csi_cfg));
        g_vhal_csi_cfg.wls_processing_input.enableCsi = 1;
        g_csi_initialized = true;
        ALOGV("CSI configuration initialized");
    }
}

/**
 * @brief Handle CSI vendor event
 * @param iface     WiFi interface handle
 * @param data      CSI event data
 * @param len       Length of CSI event data
 * @return          WIFI_SUCCESS on success
 */
wifi_error handle_csi_event(wifi_interface_handle iface, u8 *data, int len)
{
    wifi_error ret;
    unsigned int resArray[8];

    if (!data || len <= 0) {
        ALOGE("handle_csi_event: Invalid CSI data");
        return WIFI_ERROR_INVALID_ARGS;
    }

    /* Initialize CSI config if not done */
    init_csi_config();

    /* Process CSI event using libcsi */
    event_header *evt = (event_header *)data;

    proc_csi_event_wls(evt, resArray, &g_vhal_csi_cfg);

    /* Send CSI ACK to firmware */
    ret = send_csi_ack(iface, resArray);
    if (ret != WIFI_SUCCESS) {
        ALOGE("handle_csi_event: Failed to send CSI ACK");
    }

    return ret;
}

/**
 * @brief Send CSI ACK via IOCTL
 * @param iface     WiFi interface handle
 * @param resArray  Array containing CSI processing results
 *
 * @return          WIFI_SUCCESS on success, WIFI_ERROR_* on failure
 */
wifi_error send_csi_ack(wifi_interface_handle iface, unsigned int *resArray)
{
    int ret = WIFI_SUCCESS;
    u8 *buffer = NULL;
    hostcmd_csi_ack *phostcmd = NULL;
    interface_info *ifaceInfo = getIfaceInfo(iface);
    struct ifreq ifr;
    android_wifi_priv_cmd priv_cmd;
    int sockfd = -1;

    /* Validate input */
    if (!iface || !resArray) {
        ALOGE("send_csi_ack: Invalid parameters");
        return WIFI_ERROR_INVALID_ARGS;
    }

    /* Allocate buffer */
    buffer = (u8 *)malloc(BUFFER_LENGTH);
    if (!buffer) {
        ALOGE("send_csi_ack: Cannot allocate buffer for command!");
        return WIFI_ERROR_OUT_OF_MEMORY;
    }

    /* Prepare buffer with hostcmd prefix */
    prepare_buffer(buffer, (char *)PRIV_CMD_HOSTCMD, 0, NULL);

    phostcmd = (hostcmd_csi_ack *)(buffer + strlen(CMD_NXP) +
                                   strlen(PRIV_CMD_HOSTCMD) + BUF_HEADER_SIZE);

    phostcmd->cmd_hdr.command = cpu_to_le16(HostCmd_CMD_DEBUG);
    phostcmd->cmd_hdr.size = S_DS_GEN + sizeof(hostcmd_csi_ack);

    phostcmd->action = 0;
    phostcmd->sub_id = CSI_ACK_SUB_ID;
    phostcmd->ack = 1;

    phostcmd->phase_roll        = resArray[0];
    phostcmd->firstpath_delay   = resArray[1];
    phostcmd->fft_size_pointer  = resArray[2];
    phostcmd->csi_tsf           = resArray[3];

    phostcmd->cmd_hdr.size += 6 * sizeof(t_u32);
    phostcmd->cmd_hdr.size = cpu_to_le16(phostcmd->cmd_hdr.size);

    /* Prepare IOCTL request */
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifaceInfo->name, IFNAMSIZ - 1);

    memset(&priv_cmd, 0, sizeof(priv_cmd));
    priv_cmd.buf = (u64)(uintptr_t)buffer;
    priv_cmd.used_len = BUFFER_LENGTH;
    priv_cmd.total_len = BUFFER_LENGTH;

    ifr.ifr_data = (char *)&priv_cmd;

    /* Create socket for IOCTL */
    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        ALOGE("send_csi_ack: Failed to create socket - %s", strerror(errno));
        free(buffer);
        return WIFI_ERROR_UNKNOWN;
    }

    /* Send IOCTL */
    if (ioctl(sockfd, MLAN_ETH_PRIV, &ifr) < 0) {
        ALOGE("send_csi_ack: IOCTL failed - %s", strerror(errno));
        ret = WIFI_ERROR_UNKNOWN;
    } else {
        /* Process response - check result field */
        HostCmd_DS_GEN *resp = (HostCmd_DS_GEN *)(buffer + strlen(CMD_NXP) +
                                                   strlen(PRIV_CMD_HOSTCMD) + BUF_HEADER_SIZE);
        if (resp->result == 0) {
            ALOGV("send_csi_ack: CSI ACK: SUCCESS (phase_roll=0x%x, firstpath_delay=0x%x, "
		"csi_tsf=0x%x)",
                  resArray[0], resArray[1], resArray[3]);
        } else {
            ALOGE("send_csi_ack: CSI ACK failed, result=%d", resp->result);
            ret = WIFI_ERROR_UNKNOWN;
        }
    }

    close(sockfd);
    free(buffer);
    return (wifi_error)ret;
}

#endif /* CSI_SUPPORT */
