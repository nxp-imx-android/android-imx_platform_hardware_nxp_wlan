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

#define LOG_TAG  "WifiHAL"

#include <utils/Log.h>

#include "common.h"
#include "cpp_bindings.h"

static void dump_radio_stat(u32 num_radio, wifi_radio_stat *radio_stat);
#if PLATFORM_SDK_VERSION >= 34
static void dump_multi_link_layer_stat(u32 num_radio, wifi_radio_stat *radio_stat,
                                       wifi_iface_ml_stat *ml_stat);
#endif
static void dump_link_layer_stat(u32 num_radio, wifi_radio_stat *radio_stat,
                                 wifi_iface_stat *iface_stat);
typedef enum {
    NXP_ATTR_LL_STATS_INVALID = 0,
    NXP_ATTR_MPDU_SIZE_THRESHOLD,
    NXP_ATTR_AGGRESSIVE_STATS_GATHERING,
    NXP_ATTR_LL_STATS_IFACE,
    NXP_ATTR_LL_STATS_NUM_RADIOS,
    NXP_ATTR_LL_STATS_RADIO,
    NXP_ATTR_LL_STATS_CLEAR_REQ_MASK,
    NXP_ATTR_LL_STATS_STOP_REQ,
    NXP_ATTR_LL_STATS_CLEAR_RSP_MASK,
    NXP_ATTR_LL_STATS_STOP_RSP,
#if PLATFORM_SDK_VERSION >= 34
    NXP_ATTR_LL_STATS_IFACE_ML,
#endif

    /* keep last */
    NXP_ATTR_LL_STATS_AFTER_LAST,
    NXP_ATTR_LL_STATS_MAX = 
    NXP_ATTR_LL_STATS_AFTER_LAST - 1

} LINK_LAYER_ATTRIBUTE;

/* radio statistics */
typedef struct {
   wifi_radio radio;                      // wifi radio (if multiple radio supported)
   u32 on_time;                           // msecs the radio is awake (32 bits number accruing over time)
   u32 tx_time;                           // msecs the radio is transmitting (32 bits number accruing over time)
   u32 num_tx_levels;                     // number of radio transmit power levels
   //u32 *tx_time_per_levels;               // pointer to an array of radio transmit per power levels in
                                          // msecs accured over time
   u32 rx_time;                           // msecs the radio is in active receive (32 bits number accruing over time)
   u32 on_time_scan;                      // msecs the radio is awake due to all scan (32 bits number accruing over time)
   u32 on_time_nbd;                       // msecs the radio is awake due to NAN (32 bits number accruing over time)
   u32 on_time_gscan;                     // msecs the radio is awake due to G?scan (32 bits number accruing over time)
   u32 on_time_roam_scan;                 // msecs the radio is awake due to roam?scan (32 bits number accruing over time)
   u32 on_time_pno_scan;                  // msecs the radio is awake due to PNO scan (32 bits number accruing over time)
   u32 on_time_hs20;                      // msecs the radio is awake due to HS2.0 scans and GAS exchange (32 bits number accruing over time)
   u32 num_channels;                      // number of channels
   wifi_channel_stat channels[];          // channel statistics
} wifi_radio_stat_nxp;

/* peer statistics */
typedef struct {
   wifi_peer_type type;           // peer type (AP, TDLS, GO etc.)
   u8 peer_mac_address[6];        // mac address
   u32 capabilities;              // peer WIFI_CAPABILITY_XXX
   bssload_info_t bssload;        // STA count and CU
   u32 num_rate;                  // number of rates
   wifi_rate_stat rate_stats[];   // per rate statistics, number of entries  = num_rate
} wifi_peer_info_nxp;


/* interface statistics */
typedef struct {
   //wifi_interface_handle iface;          // wifi interface
   wifi_interface_link_layer_info info;  // current state of the interface
   u32 beacon_rx;                        // access point beacon received count from connected AP
   u64 average_tsf_offset;               // average beacon offset encountered (beacon_TSF - TBTT)
                                         // The average_tsf_offset field is used so as to calculate the
                                         // typical beacon contention time on the channel as well may be
                                         // used to debug beacon synchronization and related power consumption issue
   u32 leaky_ap_detected;                // indicate that this AP typically leaks packets beyond the driver guard time.
   u32 leaky_ap_avg_num_frames_leaked;  // average number of frame leaked by AP after frame with PM bit set was ACK'ed by AP
   u32 leaky_ap_guard_time;              // guard time currently in force (when implementing IEEE power management based on
                                         // frame control PM bit), How long driver waits before shutting down the radio and
                                         // after receiving an ACK for a data frame with PM bit set)
   u32 mgmt_rx;                          // access point mgmt frames received count from connected AP (including Beacon)
   u32 mgmt_action_rx;                   // action frames received count
   u32 mgmt_action_tx;                   // action frames transmit count
   wifi_rssi rssi_mgmt;                  // access Point Beacon and Management frames RSSI (averaged)
   wifi_rssi rssi_data;                  // access Point Data Frames RSSI (averaged) from connected AP
   wifi_rssi rssi_ack;                   // access Point ACK RSSI (averaged) from connected AP
   wifi_wmm_ac_stat ac[WIFI_AC_MAX];     // per ac data packet statistics
   u32 num_peers;                        // number of peers
   wifi_peer_info_nxp peer_info[];           // per peer statistics
} wifi_iface_stat_nxp;

#if PLATFORM_SDK_VERSION >= 34
/* Multi link stats for interface  */
typedef struct {
    // wifi_interface_handle iface;          // Wifi interface.
    wifi_interface_link_layer_info info;  // Current state of the interface.
    int num_links;                        // Number of links.
    wifi_link_stat links[];               // Stats per link.
} wifi_iface_ml_stat_nxp;
#endif

class GetLinkStats : public WifiCommand
{
private:
    wifi_stats_result_handler Handler;
    wifi_interface_handle Iface;

public:
    GetLinkStats(wifi_interface_handle iface, wifi_stats_result_handler handler)
    : WifiCommand("GetLinkStats", iface, 0)
    {
        Handler = handler;
        Iface = iface;
    }

    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_LL_STATS_GET);
        if (ret < 0) {
            ALOGE("Failed to create message to get link layer stats - %d", ret);
            return ret;
        }
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply) {
        struct nlattr *tb_vendor[NXP_ATTR_LL_STATS_MAX + 1];
        struct nlattr *vendor_data = NULL;
        u32 num_radios = 0;
        wifi_iface_stat *iface_stat = NULL;
#if PLATFORM_SDK_VERSION >= 34
        wifi_iface_ml_stat *ml_stat = NULL;
#endif
        wifi_radio_stat *radio_stat = NULL;
        int id = 0, len = 0;
        u32 i = 0;
#if PLATFORM_SDK_VERSION >= 34
        bool is_ml_stat = false;
#endif
        wifi_iface_stat_nxp *iface_stat_nxp = NULL;
        u32 iface_len = 0;
        wifi_radio_stat *radio_stat_tmp = NULL;
        u32 radio_stat_len = 0;
        wifi_radio_stat_nxp *radio_stat_nxp = NULL;
        wifi_radio_stat_nxp *radio_stat_nxp_tmp = NULL;
        wifi_peer_info *peer_nxp = NULL;
        wifi_peer_info *peer = NULL;
        wifi_peer_info_nxp *iface_peer_nxp = NULL;
        u32 each_len = 0;
        u32 total_len = 0;
        u32 peer_size = 0;
        int ret = NL_OK;

        if (reply.get_cmd() != NL80211_CMD_VENDOR) {
            ALOGE("Ignoring reply with cmd = %d", reply.get_cmd());
            return NL_SKIP;
        }
        vendor_data = (nlattr *)(reply.get_data(NL80211_ATTR_VENDOR_DATA));
        len = reply.get_vendor_data_len();
        if (vendor_data == NULL || len == 0) {
            ALOGE("Error! No data in command response\n");
            return NL_SKIP;
        }
        id = reply.get_vendor_id();
        nla_parse(tb_vendor, NXP_ATTR_LL_STATS_MAX, vendor_data, len, NULL);

#if PLATFORM_SDK_VERSION >= 34
	if (is_driver_interface_version_atleast(mInfo, 3)) {
            /** Check if multi-link stats are present */
            if (tb_vendor[NXP_ATTR_LL_STATS_IFACE_ML]) {
                is_ml_stat = true;
                ALOGV("Received multi-link layer stats");
            } else if (tb_vendor[NXP_ATTR_LL_STATS_IFACE]) {
                is_ml_stat = false;
                ALOGV("Received legacy/single-link layer stats");
            } else {
                ALOGE("No interface stats found in response\n");
                return NL_SKIP;
            }
	} else {
#endif
            //Driver does not have support for multi link layer stats
            if (tb_vendor[NXP_ATTR_LL_STATS_IFACE]) {
#if PLATFORM_SDK_VERSION >= 34
                is_ml_stat = false;
#endif
                ALOGV("Received legacy/single-link layer stats");
            } else {
                ALOGE("No interface stats found in response\n");
                return NL_SKIP;
	    }
#if PLATFORM_SDK_VERSION >= 34
	}
#endif

        /** Process Num of RADIO */
        if(!tb_vendor[NXP_ATTR_LL_STATS_NUM_RADIOS]){
            ALOGE("NXP_ATTR_LL_STATS_NUM_RADIOS not found\n");
            return NL_SKIP;
        }
        num_radios = nla_get_u32(tb_vendor[NXP_ATTR_LL_STATS_NUM_RADIOS]);

        if (num_radios > MAX_NUM_RADIOS) {
            ALOGE("Invalid num radios : %d\n", num_radios);
            return NL_SKIP;
        }
        /** Process RADIO */
        if(!tb_vendor[NXP_ATTR_LL_STATS_RADIO]){
            ALOGE("NXP_ATTR_LL_STATS_RADIO not found\n");
            return NL_SKIP;
        }
        radio_stat_nxp = (wifi_radio_stat_nxp *)nla_data(tb_vendor[NXP_ATTR_LL_STATS_RADIO]);
        /* Check len and Count total len need to malloc */
        radio_stat_nxp_tmp = radio_stat_nxp;
        for (i=0; i < num_radios; i++) {
            each_len = sizeof(wifi_radio_stat_nxp) + radio_stat_nxp_tmp->num_channels * sizeof(wifi_channel_stat);
            total_len += each_len;
            radio_stat_len += sizeof(wifi_radio_stat) + radio_stat_nxp_tmp->num_channels * sizeof(wifi_channel_stat);
            radio_stat_nxp_tmp = (wifi_radio_stat_nxp *)((u8 *)radio_stat_nxp_tmp + each_len);
        }
        if (!radio_stat_len || !total_len || total_len != (u32)nla_len(tb_vendor[NXP_ATTR_LL_STATS_RADIO])) {
            ALOGE("NXP_ATTR_LL_STATS_RADIO len not right: radio_stat_len=%d total_len=%d attrlen=%d\n",
                radio_stat_len, total_len, nla_len(tb_vendor[NXP_ATTR_LL_STATS_RADIO]));
            return NL_SKIP;
        }

        /* malloc radio stat and copy the data from driver to HAL */
        radio_stat = (wifi_radio_stat *)malloc(radio_stat_len);
        if (radio_stat == NULL) {
            ALOGE("Could not allocate radio_stat");
            return NL_SKIP;
        }
        memset(radio_stat, 0, radio_stat_len);
        radio_stat_tmp= radio_stat;
        radio_stat_nxp_tmp = radio_stat_nxp;
        for (i=0; i<num_radios; i++) {
            radio_stat_tmp->radio = radio_stat_nxp_tmp->radio;
            radio_stat_tmp->on_time = radio_stat_nxp_tmp->on_time;
            radio_stat_tmp->tx_time = radio_stat_nxp_tmp->tx_time;
#if !defined(ANDROID_6)
            radio_stat_tmp->num_tx_levels = radio_stat_nxp_tmp->num_tx_levels;
            radio_stat_tmp->tx_time_per_levels = NULL;
#endif
            radio_stat_tmp->rx_time = radio_stat_nxp_tmp->rx_time;
            radio_stat_tmp->on_time_scan = radio_stat_nxp_tmp->on_time_scan;
            radio_stat_tmp->on_time_nbd = radio_stat_nxp_tmp->on_time_nbd;
            radio_stat_tmp->on_time_gscan = radio_stat_nxp_tmp->on_time_gscan;
            radio_stat_tmp->on_time_roam_scan = radio_stat_nxp_tmp->on_time_roam_scan;
            radio_stat_tmp->on_time_pno_scan = radio_stat_nxp_tmp->on_time_pno_scan;
            radio_stat_tmp->on_time_hs20 = radio_stat_nxp_tmp->on_time_hs20;
            radio_stat_tmp->num_channels = radio_stat_nxp_tmp->num_channels;
//copy the channel stats for Android version greater than Android-9
#if !defined(ANDROID_6) && !defined(ANDROID_7) && !defined(ANDROID_8) && !defined(ANDROID_9)
            memcpy(radio_stat_tmp->channels, radio_stat_nxp_tmp->channels, radio_stat_nxp_tmp->num_channels * sizeof(wifi_channel_stat));
            radio_stat_tmp = (wifi_radio_stat *)((u8 *)radio_stat_tmp + sizeof(wifi_radio_stat) + radio_stat_nxp_tmp->num_channels * sizeof(wifi_channel_stat));
            radio_stat_nxp_tmp = (wifi_radio_stat_nxp *)((u8 *)radio_stat_nxp_tmp +sizeof(wifi_radio_stat_nxp) + radio_stat_nxp_tmp->num_channels * sizeof(wifi_channel_stat));
#endif
        }

#if PLATFORM_SDK_VERSION >= 34
        if (is_ml_stat) {
            // Process Multi-Link Stats
            wifi_iface_ml_stat_nxp *ml_stat_nxp =
                (wifi_iface_ml_stat_nxp *)nla_data(tb_vendor[NXP_ATTR_LL_STATS_IFACE_ML]);
            if (ml_stat_nxp == NULL) {
                ALOGE("Could not get ml_stat_nxp");
                ret = NL_SKIP;
                goto exit;
            }

            // Calculate total size for AOSP ml_stat (with iface handle)
            u32 ml_stat_nxp_len = nla_len(tb_vendor[NXP_ATTR_LL_STATS_IFACE_ML]);
            u32 ml_stat_len = sizeof(wifi_interface_handle) + ml_stat_nxp_len;

            u32 rem_len = ml_stat_nxp_len; //Used to validate the NXP_ATTR_LL_STATS_IFACE_ML received length
            u32 fixed_ml_stat_nxp_size = offsetof(wifi_iface_ml_stat_nxp, links);
            if (rem_len < fixed_ml_stat_nxp_size) {
                ALOGE("no fixed_ml_stat_nxp  data!! rem_len: %d, "
                       "fixed_ml_stat_nxp_size: %d", rem_len, fixed_ml_stat_nxp_size);
                ret = NL_SKIP;
                goto exit;
            }

            ml_stat = (wifi_iface_ml_stat *)malloc(ml_stat_len);
            if (ml_stat == NULL) {
                ALOGE("Could not allocate ml_stat");
                ret = NL_SKIP;
                goto exit;
            }
            memset(ml_stat, 0, ml_stat_len);

            // Set iface handle
            ml_stat->iface = Iface;

            // Copy interface info
            memcpy(&ml_stat->info, &ml_stat_nxp->info, sizeof(ml_stat_nxp->info));
            rem_len -= sizeof(ml_stat_nxp->info);

            if (ml_stat_nxp->num_links > MAX_MLO_LINK) {
                ALOGE("invalid num links :%d\n", ml_stat_nxp->num_links);
                ret = NL_SKIP;
                goto exit;
            }
            ml_stat->num_links = ml_stat_nxp->num_links;
            rem_len -= sizeof(ml_stat_nxp->num_links);

            // Copy link stats from driver to vhal
            wifi_link_stat *link_nxp = ml_stat_nxp->links;
            wifi_link_stat *link = ml_stat->links;

            for (i = 0; i < ml_stat->num_links; i++) {
                u32 fixed_per_link_size = offsetof(wifi_link_stat, peer_info);
                if (rem_len < fixed_per_link_size) {
                    ALOGE("link_idx[%d]: no fixed wifi_link_stat data!!, rem_len %d, fixed link stat data %d\n",
                        i, rem_len, fixed_per_link_size);
                    ret = NL_SKIP;
                    goto exit;
                }
                // Copy fixed fields
                memcpy(link, link_nxp, fixed_per_link_size);
                rem_len -= fixed_per_link_size;

                if (link->num_peers != NUM_PEER_AP) {
                    ALOGE("link_idx[%d]: Invalid num peer :%d\n", i, link->num_peers);
                    ret = NL_SKIP;
                    goto exit;
                }

                // Calculate per_link_size which will be used to move to next link
                u32 per_link_size = fixed_per_link_size;
                peer_nxp = link_nxp->peer_info;
                peer = link->peer_info;
                // Copy peer info
                for (int j = 0; j < link->num_peers; j++) {
                    peer_size = offsetof(wifi_peer_info, rate_stats) +
                               (peer_nxp->num_rate * sizeof(wifi_rate_stat));
                    if (rem_len < peer_size) {
                        ALOGE("link_idx[%d]: no peer_info data!!,j: %d,  rem_len %d, peer_size %d\n",
                              i, j, rem_len, peer_size);
                        ret = NL_SKIP;
                        goto exit;
                    }
                    peer->type = peer_nxp->type;
                    memcpy(peer->peer_mac_address, peer_nxp->peer_mac_address, 6);
                    peer->capabilities = peer_nxp->capabilities;
#if PLATFORM_SDK_VERSION >= 31
                    peer->bssload.sta_count = peer_nxp->bssload.sta_count;
                    peer->bssload.chan_util = peer_nxp->bssload.chan_util;
#endif
                    peer->num_rate = peer_nxp->num_rate;
                    memcpy(peer->rate_stats, peer_nxp->rate_stats,
                           (sizeof(wifi_rate_stat) * peer->num_rate));

                    peer_nxp = (wifi_peer_info *)((u8 *)peer_nxp + peer_size);
                    peer = (wifi_peer_info *)((u8 *)peer + peer_size);
                    per_link_size += peer_size;
                    rem_len -= peer_size;
                }

                link_nxp = (wifi_link_stat *)((u8 *)link_nxp + per_link_size);
                link = (wifi_link_stat *)((u8 *)link + per_link_size);
            }

            ALOGV("Multi-link stats: num_links=%d", ml_stat->num_links);

            // Dump multi-link stats
            dump_multi_link_layer_stat(num_radios, radio_stat, ml_stat);

            // Call handler with multi-link stats
            if (Handler.on_multi_link_stats_results) {
                (Handler.on_multi_link_stats_results)(id, ml_stat, num_radios, radio_stat);
            } else {
                ALOGW("No multi-link stats handler registered");
            }
        } else {
#endif //PLATFORM_SDK_VERSION >= 34
            /** Process IFACE */
            iface_stat_nxp = (wifi_iface_stat_nxp *)nla_data(tb_vendor[NXP_ATTR_LL_STATS_IFACE]);
            if (iface_stat_nxp == NULL) {
                ALOGE("Could not allocate iface_stat_nxp");
                ret = NL_SKIP;
                goto exit;
            }
            iface_len = nla_len(tb_vendor[NXP_ATTR_LL_STATS_IFACE]) + sizeof(wifi_interface_handle);
            iface_stat = (wifi_iface_stat *)malloc(iface_len);
            if (iface_stat == NULL) {
                ALOGE("Could not allocate iface_stat");
                ret = NL_SKIP;
                goto exit;
            }
            memset(iface_stat, 0, iface_len);
            iface_stat->iface = NULL;

            /*Copy the iface stat elements one by one.*/
            memcpy((u8 *)&iface_stat->info, &iface_stat_nxp->info,sizeof(iface_stat_nxp->info));
            iface_stat->beacon_rx = iface_stat_nxp->beacon_rx;
            iface_stat->average_tsf_offset = iface_stat_nxp->average_tsf_offset;
            iface_stat->leaky_ap_detected = iface_stat_nxp->leaky_ap_detected;
            iface_stat->leaky_ap_avg_num_frames_leaked = iface_stat_nxp->leaky_ap_avg_num_frames_leaked;
            iface_stat->leaky_ap_guard_time = iface_stat_nxp->leaky_ap_guard_time;
            iface_stat->mgmt_rx = iface_stat_nxp->mgmt_rx;
            iface_stat->mgmt_action_rx = iface_stat_nxp->mgmt_action_rx;
            iface_stat->mgmt_action_tx = iface_stat_nxp->mgmt_action_tx;
            iface_stat->rssi_mgmt = iface_stat_nxp->rssi_mgmt;
            iface_stat->rssi_data = iface_stat_nxp->rssi_data;
            iface_stat->rssi_ack = iface_stat_nxp->rssi_ack;
            memcpy((u8 *)iface_stat->ac, iface_stat_nxp->ac,sizeof(wifi_wmm_ac_stat)*WIFI_AC_MAX);
            iface_stat->num_peers = iface_stat_nxp->num_peers;
            iface_peer_nxp = iface_stat_nxp->peer_info;
            peer = iface_stat->peer_info;
            for (i = 0; i < iface_stat->num_peers; i++) {
                peer_size = offsetof(wifi_peer_info, rate_stats) +
                               (iface_peer_nxp->num_rate * sizeof(wifi_rate_stat));
                peer->type = iface_peer_nxp->type;
                memcpy(peer->peer_mac_address, iface_peer_nxp->peer_mac_address, 6);
                peer->capabilities = iface_peer_nxp->capabilities;
#if PLATFORM_SDK_VERSION >= 31
                peer->bssload.sta_count = iface_peer_nxp->bssload.sta_count;
                peer->bssload.chan_util = iface_peer_nxp->bssload.chan_util;
#endif
                peer->num_rate = iface_peer_nxp->num_rate;
                memcpy(peer->rate_stats, iface_peer_nxp->rate_stats,
                       (sizeof(wifi_rate_stat) * peer->num_rate));
                iface_peer_nxp = (wifi_peer_info_nxp *)((u8 *)iface_peer_nxp + peer_size);
                peer = (wifi_peer_info *)((u8 *)peer + peer_size);
            }

            // Dump legacy stats
            dump_link_layer_stat(num_radios, radio_stat, iface_stat);
            if (Handler.on_link_stats_results) {
                (Handler.on_link_stats_results)(id, iface_stat, num_radios, radio_stat);
            } else {
                ALOGW("No linklayer stats handler registered");
            }
#if PLATFORM_SDK_VERSION >= 34
        }
#endif

exit:
        if (radio_stat)
            free(radio_stat);
        if (iface_stat)
            free(iface_stat);
#if PLATFORM_SDK_VERSION >= 34
        if (ml_stat)
            free(ml_stat);
#endif
        return ret;
    }
};

class SetLinkStats : public WifiCommand
{
private:
    wifi_link_layer_params Params;

public:
    SetLinkStats(wifi_interface_handle iface, wifi_link_layer_params params)
    :WifiCommand("SetLinkStats", iface, 0)
    {
        Params = params;
    }
    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_LL_STATS_SET);
        if (ret < 0) {
            ALOGE("Failed to create message to set link layer stats - %d", ret);
            return ret;
        }
        nlattr *data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
        ret = mMsg.put_u32(NXP_ATTR_MPDU_SIZE_THRESHOLD, Params.mpdu_size_threshold);
        if (ret < 0)
            return ret;
        ret = mMsg.put_u32(NXP_ATTR_AGGRESSIVE_STATS_GATHERING,Params.aggressive_statistics_gathering);
        if (ret < 0)
            return ret;
        mMsg.attr_end(data);
        return WIFI_SUCCESS;
    }
    virtual int handleResponse(WifiEvent& reply) {
        /* Nothing to do on response! */
        return NL_SKIP;
    }
};

wifi_error wifi_get_link_stats(wifi_request_id id, wifi_interface_handle iface, 
                                  wifi_stats_result_handler handler)
{
    int ret = 0;
    GetLinkStats GetStats(iface, handler);
    ret = GetStats.requestResponse();
    return (wifi_error) ret;
}

wifi_error wifi_set_link_stats(wifi_interface_handle iface, wifi_link_layer_params params)
{
    int ret = 0;
    SetLinkStats SetStats(iface, params);
    ret = SetStats.requestResponse();
    return (wifi_error)ret;
}

class ClearLinkStats : public WifiCommand
{
private:
    u32 clearReqMask;
    u32 *clearRspMask;
    u8 stopReq;
    u8 *stopRsp;

public:
    ClearLinkStats (wifi_interface_handle iface, u32 stats_clear_req_mask,
                        u32 *stats_clear_rsp_mask, u8 stop_req, u8 *stop_rsp)
    : WifiCommand("ClearLinkStats", iface, 0)
    {
        clearReqMask = stats_clear_req_mask;
        clearRspMask = stats_clear_rsp_mask;
        stopReq = stop_req;
        stopRsp = stop_rsp;
    }

    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_LL_STATS_CLR);
        if(ret < 0){
            ALOGE("Failed to create message to clear link stats - %d", ret);
            return ret;
        }
        nlattr *data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
        ret = mMsg.put_u32(NXP_ATTR_LL_STATS_CLEAR_REQ_MASK, clearReqMask);
        if (ret < 0)
            return ret;
        ret = mMsg.put_u8(NXP_ATTR_LL_STATS_STOP_REQ, stopReq);
        if (ret < 0)
            return ret;
        mMsg.attr_end(data);
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply){
        if (reply.get_cmd() != NL80211_CMD_VENDOR) {
            ALOGE("Ignoring reply with cmd = %d", reply.get_cmd());
            return NL_SKIP;
        }
        nlattr *vendor_data =(nlattr *)(reply.get_data(NL80211_ATTR_VENDOR_DATA));
        int len = reply.get_vendor_data_len();
        if (vendor_data == NULL || len == 0) {
            ALOGE("Error! No data in command response");
            return NL_SKIP;
        }
        struct nlattr *tb_vendor[NXP_ATTR_LL_STATS_MAX + 1];
        nla_parse(tb_vendor, NXP_ATTR_LL_STATS_MAX, vendor_data, len, NULL);
        if(!tb_vendor[NXP_ATTR_LL_STATS_CLEAR_RSP_MASK]){
            ALOGE("NXP_ATTR_LL_STATS_CLEAR_RSP_MASK not found\n");
            return NL_SKIP;
        }
        clearRspMask = (u32 *)nla_data(tb_vendor[NXP_ATTR_LL_STATS_CLEAR_RSP_MASK]);
        if(!tb_vendor[NXP_ATTR_LL_STATS_STOP_RSP]){
            ALOGE("NXP_ATTR_LL_STATS_STOP_RSP not found\n");
            return NL_SKIP;
        }
        stopRsp = (u8 *)nla_data(tb_vendor[NXP_ATTR_LL_STATS_STOP_RSP]);
        return NL_OK;
    }
};

wifi_error wifi_clear_link_stats(wifi_interface_handle iface, u32 stats_clear_req_mask, 
                                     u32 *stats_clear_rsp_mask, u8 stop_req, u8 *stop_rsp)
{
    int ret = 0;
    ClearLinkStats ClearStats(iface, stats_clear_req_mask, stats_clear_rsp_mask, 
                              stop_req, stop_rsp);
    ret = ClearStats.requestResponse();
    return (wifi_error) ret;
}

//Dump functions
/**
 * @brief Dump radio statistics (handles variable-length channel array)
 *
 * @param num_radio        Number of radios
 * @param radio_stat       Pointer to wifi_radio_stat array
 */
static void dump_radio_stat(u32 num_radio, wifi_radio_stat *radio_stat)
{
    u32 i, j;
    wifi_radio_stat *radio = NULL;
    u8 *radio_ptr = NULL;

    ALOGV("========== Wi-Fi Radio Statistics ========== \n Number of radios: %u", num_radio);

    // Initialize pointer to first radio
    radio_ptr = (u8 *)radio_stat;

    for (i = 0; i < num_radio; i++) {
        radio = (wifi_radio_stat *)radio_ptr;

        ALOGV("---------- Radio [%d] ---------- \n"
              "radio=%d, on_time=%u ms, tx_time=%u ms, rx_time=%u ms, "
              "on_time_scan=%u ms, on_time_nbd=%u ms, on_time_gscan=%u ms, "
              "on_time_roam_scan=%u ms, on_time_pno_scan=%u ms, on_time_hs20=%u ms"
#if !defined(ANDROID_6)
              ", num_tx_levels=%u"
#endif
              ", num_channels=%u",
              i, radio->radio, radio->on_time, radio->tx_time, radio->rx_time,
              radio->on_time_scan, radio->on_time_nbd, radio->on_time_gscan,
              radio->on_time_roam_scan, radio->on_time_pno_scan, radio->on_time_hs20
#if !defined(ANDROID_6)
              , radio->num_tx_levels
#endif
              , radio->num_channels);

        /* Channel Statistics */
        for (j = 0; j < radio->num_channels; j++) {
            wifi_channel_stat *chan = &radio->channels[j];
            ALOGV("  Channel[%d]: center_freq=%u MHz, center_freq0=%u, center_freq1=%u, "
                  "width=%u, on_time=%u ms, cca_busy_time=%u ms",
                  j, chan->channel.center_freq, chan->channel.center_freq0,
                  chan->channel.center_freq1, chan->channel.width,
                  chan->on_time, chan->cca_busy_time);
        }

        /* Calculate size of current radio_stat and advance pointer */
        u32 radio_size = sizeof(wifi_radio_stat) +
                        (radio->num_channels * sizeof(wifi_channel_stat));

        // Move to next radio
        radio_ptr += radio_size;
    }
}

#if PLATFORM_SDK_VERSION >= 34
/**
 * @brief Dump multi link layer statistics
 *
 * @param num_radio        Number of radios
 * @param radio_stat       Pointer to wifi_radio_stat array
 * @param ml_stat          Pointer to wifi_iface_ml_stat
 */
static void dump_multi_link_layer_stat(u32 num_radio, wifi_radio_stat *radio_stat,
                                       wifi_iface_ml_stat *ml_stat)
{
    u32 i, j, k;
    wifi_link_stat *link = NULL;
    u8 *link_ptr = NULL;
    u32 link_size = 0, peer_size = 0;

    ALOGV("========== Multi Link Layer Statistics Dump Start ==========");

    /* Dump Radio Statistics using helper function */
    dump_radio_stat(num_radio, radio_stat);

    /* Dump Interface Statistics */
    ALOGV("========== Wi-Fi Interface Statistics ==========\n "
          "[Interface Info] mode=%d, state=%u, roaming=%u, capabilities=0x%x, "
          "MAC=" FULL_MACSTR ", SSID=%s, BSSID=" FULL_MACSTR ", "
          "AP Country=%c%c, Country=%c%c"
#if PLATFORM_SDK_VERSION >= 31
          ", time_slicing_duty_cycle_percent=%u%%"
#endif
          ,
          ml_stat->info.mode, ml_stat->info.state,
          ml_stat->info.roaming, ml_stat->info.capabilities,
          FULL_MAC2STR(ml_stat->info.mac_addr), ml_stat->info.ssid,
          FULL_MAC2STR(ml_stat->info.bssid),
          ml_stat->info.ap_country_str[0], ml_stat->info.ap_country_str[1],
          ml_stat->info.country_str[0], ml_stat->info.country_str[1]
#if PLATFORM_SDK_VERSION >= 31
          , ml_stat->info.time_slicing_duty_cycle_percent
#endif
          );

    /* Dump Per-Link Statistics */
    ALOGV("[Multi-Link Info]: num_links=%d", ml_stat->num_links);

    // Initialize pointer to first link
    link_ptr = (u8 *)ml_stat->links;

    for (i = 0; i < ml_stat->num_links; i++) {
        link = (wifi_link_stat *)link_ptr;

        ALOGV("  ========== Link [%d] ==========\n "
              "link_id=%d, state=%d, radio=%d, frequency=%u MHz, "
              "beacon_rx=%u, average_tsf_offset=%llu, "
              "leaky_ap: detected=%u, avg_frames_leaked=%u, guard_time=%u, "
              "mgmt: rx=%u, action_rx=%u, action_tx=%u, "
              "RSSI: mgmt=%d dBm, data=%d dBm, ack=%d dBm"
#if PLATFORM_SDK_VERSION >= 31
              ", time_slicing_duty_cycle_percent=%u%%"
#endif
              ,
              i, link->link_id, link->state, link->radio, link->frequency,
              link->beacon_rx, (unsigned long long)link->average_tsf_offset,
              link->leaky_ap_detected, link->leaky_ap_avg_num_frames_leaked,
              link->leaky_ap_guard_time, link->mgmt_rx,
              link->mgmt_action_rx, link->mgmt_action_tx,
              link->rssi_mgmt, link->rssi_data, link->rssi_ack
#if PLATFORM_SDK_VERSION >= 31
              , link->time_slicing_duty_cycle_percent
#endif
              );

        /* Per-AC Statistics */
        ALOGV("    --- Per-AC Statistics ---");
        const char *ac_names[] = {"BE", "BK", "VI", "VO"};
        for (j = 0; j < WIFI_AC_MAX; j++) {
            wifi_wmm_ac_stat *ac = &link->ac[j];
            ALOGV("      AC[%s]: tx_mpdu=%u, rx_mpdu=%u, tx_mcast=%u, rx_mcast=%u, "
                  "rx_ampdu=%u, tx_ampdu=%u, mpdu_lost=%u, "
                  "retries=%u (short=%u, long=%u), "
                  "contention: min=%u us, max=%u us, avg=%u us, samples=%u",
                  ac_names[j], ac->tx_mpdu, ac->rx_mpdu, ac->tx_mcast, ac->rx_mcast,
                  ac->rx_ampdu, ac->tx_ampdu, ac->mpdu_lost,
                  ac->retries, ac->retries_short, ac->retries_long,
                  ac->contention_time_min, ac->contention_time_max,
                  ac->contention_time_avg, ac->contention_num_samples);
        }

        /* Peer Statistics */
        ALOGV("    --- Peer Statistics --- num_peers=%u", link->num_peers);
        wifi_peer_info *peer = link->peer_info;
        /* Calculate size of current link_stat and advance pointer to next link */
        link_size = offsetof(wifi_link_stat, peer_info);
        for (j = 0; j < link->num_peers; j++) {
            ALOGV("      Peer[%d]: type=%u, MAC=" FULL_MACSTR ", capabilities=0x%x"
#if PLATFORM_SDK_VERSION >= 31
                  ", BSS Load: sta_count=%u, chan_util=%u"
#endif
                  ", num_rate=%u",
                  j, peer->type, FULL_MAC2STR(peer->peer_mac_address), peer->capabilities
#if PLATFORM_SDK_VERSION >= 31
                  , peer->bssload.sta_count, peer->bssload.chan_util
#endif
                  , peer->num_rate);

            /* Rate Statistics */
            for (k = 0; k < peer->num_rate; k++) {
                wifi_rate_stat *rate = &peer->rate_stats[k];
                ALOGV("         Rate[%d]: preamble=%u, nss=%u, bw=%u, mcs=%u, bitrate=%u Mbps, "
                      "tx_mpdu=%u, rx_mpdu=%u, mpdu_lost=%u, retries=%u (short=%u, long=%u)",
                      k, rate->rate.preamble, rate->rate.nss, rate->rate.bw,
                      rate->rate.rateMcsIdx, rate->rate.bitrate,
                      rate->tx_mpdu, rate->rx_mpdu, rate->mpdu_lost,
                      rate->retries, rate->retries_short, rate->retries_long);
            }

            peer_size = offsetof(wifi_peer_info, rate_stats) +
                           (sizeof(wifi_rate_stat) * peer->num_rate);
            peer = (wifi_peer_info *)((u8 *)peer + peer_size);

            link_size += peer_size;
        }

        // Move to next link
        link_ptr += link_size;
    }

    ALOGV("========== Multi Link Layer Statistics Dump End ==========");
}
#endif //PLATFORM_SDK_VERSION >= 34

/**
 * @brief Dump legacy/single-link layer statistics
 *
 * @param num_radio        Number of radios
 * @param radio_stat       Pointer to wifi_radio_stat array
 * @param iface_stat       Pointer to wifi_iface_stat
 */
static void dump_link_layer_stat(u32 num_radio, wifi_radio_stat *radio_stat,
                                 wifi_iface_stat *iface_stat)
{
    u32 j, k, peer_size = 0;

    ALOGV("========== Link Layer Statistics Dump Start ==========");

    /* Dump Radio Statistics using helper function */
    dump_radio_stat(num_radio, radio_stat);

    /* Dump Interface Statistics */
    ALOGV("========== Wi-Fi Interface Statistics ==========\n "
          "[Interface Info] mode=%d, state=%u, roaming=%u, capabilities=0x%x, "
          "MAC=" FULL_MACSTR ", SSID=%s, BSSID=" FULL_MACSTR ", "
          "AP Country=%c%c, Country=%c%c"
#if PLATFORM_SDK_VERSION >= 31
          ", time_slicing_duty_cycle_percent=%u%%"
#endif
          ,
          iface_stat->info.mode, iface_stat->info.state,
          iface_stat->info.roaming, iface_stat->info.capabilities,
          FULL_MAC2STR(iface_stat->info.mac_addr), iface_stat->info.ssid,
          FULL_MAC2STR(iface_stat->info.bssid),
          iface_stat->info.ap_country_str[0], iface_stat->info.ap_country_str[1],
          iface_stat->info.country_str[0], iface_stat->info.country_str[1]
#if PLATFORM_SDK_VERSION >= 31
          , iface_stat->info.time_slicing_duty_cycle_percent
#endif
          );

    ALOGV("[iface Stats]: beacon_rx=%u, average_tsf_offset=%llu, "
          "leaky_ap: detected=%u, avg_frames_leaked=%u, guard_time=%u, "
          "mgmt: rx=%u, action_rx=%u, action_tx=%u, "
          "RSSI: mgmt=%d dBm, data=%d dBm, ack=%d dBm",
          iface_stat->beacon_rx, (unsigned long long)iface_stat->average_tsf_offset,
          iface_stat->leaky_ap_detected, iface_stat->leaky_ap_avg_num_frames_leaked,
          iface_stat->leaky_ap_guard_time, iface_stat->mgmt_rx,
          iface_stat->mgmt_action_rx, iface_stat->mgmt_action_tx,
          iface_stat->rssi_mgmt, iface_stat->rssi_data, iface_stat->rssi_ack);

    /* Per-AC Statistics */
    ALOGV("  --- Per-AC Statistics ---");
    const char *ac_names[] = {"BE", "BK", "VI", "VO"};
    for (j = 0; j < WIFI_AC_MAX; j++) {
        wifi_wmm_ac_stat *ac = &iface_stat->ac[j];
        ALOGV("    AC[%s]: tx_mpdu=%u, rx_mpdu=%u, tx_mcast=%u, rx_mcast=%u, "
              "rx_ampdu=%u, tx_ampdu=%u, mpdu_lost=%u, "
              "retries=%u (short=%u, long=%u), "
              "contention: min=%u us, max=%u us, avg=%u us, samples=%u",
              ac_names[j], ac->tx_mpdu, ac->rx_mpdu, ac->tx_mcast, ac->rx_mcast,
              ac->rx_ampdu, ac->tx_ampdu, ac->mpdu_lost,
              ac->retries, ac->retries_short, ac->retries_long,
              ac->contention_time_min, ac->contention_time_max,
              ac->contention_time_avg, ac->contention_num_samples);
    }

    /* Peer Statistics */
    ALOGV("  --- Peer Statistics --- num_peers=%u", iface_stat->num_peers);
    wifi_peer_info *peer = iface_stat->peer_info;
    for (j = 0; j < iface_stat->num_peers; j++) {
        ALOGV("    Peer[%d]: type=%u, MAC=" FULL_MACSTR ", capabilities=0x%x"
#if PLATFORM_SDK_VERSION >= 31
              ", BSS Load: sta_count=%u, chan_util=%u"
#endif
              ", num_rate=%u",
              j, peer->type, FULL_MAC2STR(peer->peer_mac_address), peer->capabilities
#if PLATFORM_SDK_VERSION >= 31
              , peer->bssload.sta_count, peer->bssload.chan_util
#endif
              , peer->num_rate);

        /* Rate Statistics */
        for (k = 0; k < peer->num_rate; k++) {
            wifi_rate_stat *rate = &peer->rate_stats[k];
            ALOGV("       Rate[%d]: preamble=%u, nss=%u, bw=%u, mcs=%u, bitrate=%u Mbps, "
                  "tx_mpdu=%u, rx_mpdu=%u, mpdu_lost=%u, retries=%u (short=%u, long=%u)",
                  k, rate->rate.preamble, rate->rate.nss, rate->rate.bw,
                  rate->rate.rateMcsIdx, rate->rate.bitrate,
                  rate->tx_mpdu, rate->rx_mpdu, rate->mpdu_lost,
                  rate->retries, rate->retries_short, rate->retries_long);
        }

        peer_size = offsetof(wifi_peer_info, rate_stats) +
                      (sizeof(wifi_rate_stat) * peer->num_rate);
        peer = (wifi_peer_info *)((u8 *)peer + peer_size);
    }

    ALOGV("========== Link Layer Statistics Dump End ==========");
}
