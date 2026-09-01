/* 
 * Copyright (C) 2017 The Android Open Source Project
 * Portions copyright (C) 2017 Broadcom Limited
 * Portions copyright 2015-2021 NXP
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
#include <cutils/properties.h>
#include <errno.h>

#include <linux/pkt_sched.h>
#include <netlink/object-api.h>
#include <netlink/netlink.h>
#include <netlink/socket.h>
#include <netlink/attr.h>
#include <netlink/msg.h>

#include <sys/stat.h>
#include <dirent.h>
#include <net/if.h>
#include <android-base/logging.h>

#include "common.h"

#define LOG_TAG  "WifiHAL"

#include <utils/Log.h>

#include "common.h"
#include "cpp_bindings.h"
#if PLATFORM_SDK_VERSION >= 34
#include <hardware_legacy/rtt.h>
#include <hardware_legacy/roam.h>
#else
#include "rtt.h"
#include "roam.h"
#endif

/*
 BUGBUG: normally, libnl allocates ports for all connections it makes; but
 being a static library, it doesn't really know how many other netlink connections
 are made by the same process, if connections come from different shared libraries.
 These port assignments exist to solve that problem - temporarily. We need to fix
 libnl to try and allocate ports across the entire process.
 */

#define WIFI_HAL_CMD_SOCK_PORT       644
#define WIFI_HAL_EVENT_SOCK_PORT     645

/*
* Defines for wifi_wait_for_driver_ready()
* Specify durations between polls and max wait time 
*/
#define POLL_DRIVER_DURATION_US (100000)  /*100ms*/
#define POLL_DRIVER_MAX_TIME_MS (20000)  /*20s*/
#define POLL_FW_RESET_STATUS_TIME_MS (3000)  /*3s*/


#define PROP_VENDOR_TRIGGER_PDN "vendor.nxp.trigger_pdn"
#define PROP_VENDOR_START_CSI_DAEMON "vendor.nxp.wifi.start_csi_daemon"

#if defined(NXP_POST_RECOVERY_SCRIPT)
#define PROP_VENDOR_WIFI_INIT_CONF "vendor.nxp.wifi.init_conf"
#endif //NXP_POST_RECOVERY_SCRIPT

static void internal_event_handler(wifi_handle handle, int events);
static int internal_no_seq_check(nl_msg *msg, void *arg);
static int internal_valid_message_handler(nl_msg *msg, void *arg);
static int wifi_get_multicast_id(wifi_handle handle, const char *name, const char *group);
static int wifi_add_membership(wifi_handle handle, const char *group);
static wifi_error wifi_init_interfaces(wifi_handle handle);
wifi_error wifi_get_driver_interface_version(hal_info *info);
#if defined(NXP_VHAL_PRIV_CMD)
static int process_ch_load_results(int sockfd, wifi_ch_load *ch_stats);
static int uap_ioctl(u8 * cmd, u16 * size, u16 buf_size);
#endif //NXP_VHAL_PRIV_CMD
wifi_error wifi_configure_nd_offload(wifi_interface_handle iface, u8 enable);
wifi_error wifi_start_rssi_monitoring(wifi_request_id id, wifi_interface_handle iface, s8 max_rssi,
                                           s8 min_rssi, wifi_rssi_event_handler eh);
wifi_error wifi_stop_rssi_monitoring(wifi_request_id id, wifi_interface_handle iface);

static wifi_error wifi_read_packet_filter(wifi_interface_handle handle, u32 src_offset, u8 *host_dst, u32 length);
#if defined(NXP_VHAL_PRIV_CMD)
/** Device name */
char    intf_name[IFNAMSIZ + 1];
char    uap_intf_name[IFNAMSIZ + 1];
#endif //NXP_VHAL_PRIV_CMD
bool fw_reload_in_progress = false;
/**
* API to set packe filter
* @param program        pointer to the program byte-code
* @param len               length of the program byte_code 
*/
wifi_error wifi_set_packet_filter(wifi_interface_handle iface, const u8* program, u32 len);
wifi_error wifi_start_wake_reason_cnt(hal_info * info);

/**
* API to get packet filter capabilities. Returns the chipset's hardware filtering capabilities
* @param version         pointer to version of the packet filter interpreter supported, filled in upon return. 0 indicates no support
* @param max_len       pointer to maximum size of the filter bytecode, filled in upon return
*/
wifi_error wifi_get_packet_filter_capabilities(wifi_interface_handle handle, u32* version, u32* max_len);
wifi_error wifi_get_wake_reason_stats(wifi_interface_handle iface, 
                                            WLAN_DRIVER_WAKE_REASON_CNT *wifi_wake_reason_cnt);
wifi_error wifi_get_valid_channels(wifi_interface_handle handle, int band, int max_channels, 
                                        wifi_channel *channels, int *num_channels);
static wifi_error wifi_get_usable_channels(wifi_handle handle, u32 band_mask, u32 iface_mode_mask,
		u32 filter_mask, u32 max_size, u32* size, wifi_usable_channel* channels);

typedef enum wifi_attr {
    NXP_ATTR_WIFI_COMMON_INVALID = 0,
    NXP_ATTR_SET_SCAN_MAC_OUI,
    NXP_ATTR_SUPPORTED_FEATURE_SET,
    NXP_ATTR_NODFS,
    NXP_ATTR_COUNTRY_CODE,
    NXP_ATTR_VALID_CHANNELS_BAND,
    NXP_ATTR_VALID_CHANNELS_NUM_CHANNELS,
    NXP_ATTR_VALID_CHANNEL_LIST,
    NXP_ATTR_CONCURRENCY_MATRIX_SET_SIZE_MAX,
    NXP_ATTR_CONCURRENCY_MATRIX_SET_SIZE,
    NXP_ATTR_CONCURRENCY_MATRIX_SET,

    NXP_ATTR_WIFI_COMMON_AFTER_LAST,
    NXP_ATTR_WIFI_COMMON_MAX =
    NXP_ATTR_WIFI_COMMON_AFTER_LAST - 1,
} wifi_attr_t;

enum wifi_rssi_monitor_attr {
    NXP_ATTR_RSSI_MONITOR_INVALID = 0,
    NXP_ATTR_RSSI_MONITOR_CONTROL,
    NXP_ATTR_RSSI_MONITOR_MIN_RSSI,
    NXP_ATTR_RSSI_MONITOR_MAX_RSSI,
    NXP_ATTR_RSSI_MONITOR_CUR_BSSID,
    NXP_ATTR_RSSI_MONITOR_CUR_RSSI,

    /* keep last */
    NXP_ATTR_RSSI_MONITOR_AFTER_LAST,
    NXP_ATTR_RSSI_MONITOR_MAX =
    NXP_ATTR_RSSI_MONITOR_AFTER_LAST - 1,
};

enum wifi_usable_channel_attributes {
    NXP_ATTR_USABLE_CHANNEL_INVALID = 0,
    NXP_ATTR_USABLE_CHANNEL_BAND = 1,
    NXP_ATTR_USABLE_CHANNEL_IFACE = 2,
    NXP_ATTR_USABLE_CHANNEL_FILTER = 3,
    NXP_ATTR_USABLE_CHANNEL_MAX_SIZE = 4,
    NXP_ATTR_USABLE_CHANNEL_SIZE = 5,
    NXP_ATTR_USABLE_CHANNEL_LIST = 6,
    NXP_ATTR_USABLE_CHANNEL_MAX,
};

enum wifi_hal_interface_version_attributes {
    NXP_ATTR_INTERFACE_VERSION_INVALID = 0,
    NXP_ATTR_VHAL_INTERFACE_VERSION = 1,
    NXP_ATTR_DRIVER_INTERFACE_VERSION = 2,
    NXP_ATTR_INTERFACE_VERSION_MAX,
};

enum wifi_attr_nd_offload
{
    NXP_WIFI_ATTR_ND_OFFLOAD_INVALID = 0,
    NXP_ATTR_ND_OFFLOAD_CONTROL,

    /* keep last */
    NXP_WIFI_ATTR_ND_OFFLOAD_AFTER_LAST,
    NXP_WIFI_ATTR_ND_OFFLOAD_MAX =
    NXP_WIFI_ATTR_ND_OFFLOAD_AFTER_LAST - 1,
};

enum wifi_attr_packet_filter 
{
    NXP_ATTR_PACKET_FILTER_INVALID = 0,
    NXP_ATTR_PACKET_FILTER_TOTAL_LENGTH,
    NXP_ATTR_PACKET_FILTER_PROGRAM,
    NXP_ATTR_PACKET_FILTER_VERSION,
    NXP_ATTR_PACKET_FILTER_DATA,
    NXP_ATTR_PACKET_FILTER_MAX_LEN,
    __NXP_ATTR_PACKET_FILTER_AFTER_LAST,
    NXP_ATTR_PACKET_FILTER_MAX = __NXP_ATTR_PACKET_FILTER_AFTER_LAST -1,
};

#if (SUPPORT_FW_RELOAD == true)

/** sdio inband reset */
#define FW_RELOAD_SDIO_INBAND_RESET 1
/** pcie card reset */
#define FW_RELOAD_PCIE_RESET 4
/** pcie inband reset */
#define FW_RELOAD_PCIE_INBAND_RESET 6

enum wifi_attr_fw_reload
{
    NXP_ATTR_FW_RELOAD_INVALID = 0,
    NXP_ATTR_FW_RELOAD_MODE = 1,
    NXP_ATTR_FW_RELOAD_AFTER_LAST,
    NXP_ATTR_FW_RELOAD_MAX = NXP_ATTR_FW_RELOAD_AFTER_LAST - 1,
};
#endif

/* Initialize/Cleanup */

wifi_interface_handle wifi_get_iface_handle(wifi_handle handle, char *name)
{
    hal_info *info = (hal_info *)handle;
    for (int i=0;i<info->num_interfaces;i++)
    {
        if (!strcmp(info->interfaces[i]->name, name))
        {
            return ((wifi_interface_handle )(info->interfaces)[i]);
        }
    }
    return NULL;
}

void wifi_socket_set_local_port(struct nl_sock *sock, uint32_t port)
{
    uint32_t pid = getpid() & 0x3FFFFF;
    ALOGV("pid = %d", pid);
    nl_socket_set_local_port(sock, pid + (port << 22));
}

static nl_sock * wifi_create_nl_socket(int port)
{
    ALOGV("create cmd socket, port = %d", port);
    struct nl_sock *sock = nl_socket_alloc();
    if (sock == NULL) {
        ALOGE("Could not create handle");
        return NULL;
    }

    wifi_socket_set_local_port(sock, port);

    struct sockaddr *addr = NULL;

    if (nl_connect(sock, NETLINK_GENERIC)) {
        ALOGE("Could not connect handle");
        nl_socket_free(sock);
        return NULL;
    }

    if (nl_socket_set_nonblocking(sock)) {
        ALOGE("Could not make socket non-blocking");
        nl_socket_free(sock);
        return NULL;
    }
    
    return sock;
}


/*initialize function pointer table with Broadcom HHAL API*/
wifi_error init_wifi_vendor_hal_func_table(wifi_hal_fn *fn)
{
    ALOGV("***init_wifi_vendor_hal_func_table***");
    if (fn == NULL) {
        return WIFI_ERROR_UNKNOWN;
    }
    fn->wifi_initialize = wifi_initialize;
    fn->wifi_wait_for_driver_ready = wifi_wait_for_driver_ready;
    fn->wifi_cleanup = wifi_cleanup;
    fn->wifi_event_loop = wifi_event_loop;
    fn->wifi_get_supported_feature_set = wifi_get_supported_feature_set;
    fn->wifi_get_concurrency_matrix = wifi_get_concurrency_matrix;
    fn->wifi_set_scanning_mac_oui =  wifi_set_scanning_mac_oui;
    fn->wifi_get_ifaces = wifi_get_ifaces;
    fn->wifi_get_iface_name = wifi_get_iface_name;
    fn->wifi_set_link_stats = wifi_set_link_stats;
    fn->wifi_get_link_stats = wifi_get_link_stats;
#if defined(NXP_VHAL_PRIV_CMD)
    fn->wifi_get_ch_load = wifi_get_ch_load;
    fn->wifi_set_wacp_mode = wifi_set_wacp_mode;
    fn->wifi_get_wacp_mode = wifi_get_wacp_mode;
    fn->wifi_set_edmac_enabled = wifi_set_edmac_enabled;
    fn->wifi_vendor_cmd_send = wifi_vendor_cmd_send;
    fn->wifi_vendor_cmd_recv = wifi_vendor_cmd_recv;
#endif
    fn->wifi_clear_link_stats = wifi_clear_link_stats;
    fn->wifi_get_valid_channels = wifi_get_valid_channels;
    fn->wifi_get_usable_channels = wifi_get_usable_channels;
    fn->wifi_rtt_range_request = wifi_rtt_range_request;
    fn->wifi_rtt_range_cancel = wifi_rtt_range_cancel;
    fn->wifi_get_rtt_capabilities = wifi_get_rtt_capabilities;
    fn->wifi_get_rtt_capabilities_v3 = wifi_get_rtt_capabilities_v3;
    fn->wifi_rtt_range_request_v3 = wifi_rtt_range_request_v3;
    fn->wifi_rtt_get_responder_info = wifi_rtt_get_responder_info;
    fn->wifi_enable_responder = wifi_enable_responder;
    fn->wifi_disable_responder = wifi_disable_responder;
    fn->wifi_set_lci = wifi_set_lci;
    fn->wifi_set_lcr = wifi_set_lcr;
    fn->wifi_set_nodfs_flag = wifi_set_nodfs_flag;
    fn->wifi_start_logging = wifi_start_logging;
    fn->wifi_set_country_code = wifi_set_country_code;
    fn->wifi_get_firmware_memory_dump = wifi_get_firmware_memory_dump;
    fn->wifi_get_driver_memory_dump = wifi_get_driver_memory_dump;
    fn->wifi_set_log_handler = wifi_set_log_handler;
    fn->wifi_reset_log_handler = wifi_reset_log_handler;
    fn->wifi_set_alert_handler = wifi_set_alert_handler;
    fn->wifi_reset_alert_handler = wifi_reset_alert_handler;
    fn->wifi_get_firmware_version = wifi_get_firmware_version;
    fn->wifi_get_ring_buffers_status = wifi_get_ring_buffers_status;
    fn->wifi_get_logger_supported_feature_set = wifi_get_logger_supported_feature_set;
    fn->wifi_get_ring_data = wifi_get_ring_data;
    fn->wifi_get_driver_version = wifi_get_driver_version;
    fn->wifi_start_rssi_monitoring = wifi_start_rssi_monitoring;
    fn->wifi_stop_rssi_monitoring = wifi_stop_rssi_monitoring;
    fn->wifi_get_wake_reason_stats = wifi_get_wake_reason_stats;
    fn->wifi_configure_nd_offload = wifi_configure_nd_offload;
    fn->wifi_start_pkt_fate_monitoring = wifi_start_pkt_fate_monitoring;
    fn->wifi_get_tx_pkt_fates = wifi_get_tx_pkt_fates;
    fn->wifi_get_rx_pkt_fates = wifi_get_rx_pkt_fates;
    fn->wifi_nan_enable_request = nan_enable_request;
    fn->wifi_nan_disable_request = nan_disable_request;
    fn->wifi_nan_publish_request = nan_publish_request;
    fn->wifi_nan_publish_cancel_request= nan_publish_cancel_request;
    fn->wifi_nan_subscribe_request = nan_subscribe_request;
    fn->wifi_nan_subscribe_cancel_request = nan_subscribe_cancel_request;
    fn->wifi_nan_transmit_followup_request = nan_transmit_followup_request;
    fn->wifi_nan_stats_request = nan_stats_request;
    fn->wifi_nan_config_request = nan_config_request;
    fn->wifi_nan_tca_request = nan_tca_request;
    fn->wifi_nan_beacon_sdf_payload_request = nan_beacon_sdf_payload_request;
    fn->wifi_nan_register_handler = nan_register_handler;
    fn->wifi_nan_get_version = nan_get_version;
    fn->wifi_nan_get_capabilities = nan_get_capabilities;
    fn->wifi_nan_data_interface_create = nan_data_interface_create;
    fn->wifi_nan_data_interface_delete = nan_data_interface_delete;
    fn->wifi_nan_data_request_initiator = nan_data_request_initiator;
    fn->wifi_nan_data_indication_response = nan_data_indication_response;
    fn->wifi_nan_data_end = nan_data_end;
    fn->wifi_set_packet_filter = wifi_set_packet_filter;
    fn->wifi_read_packet_filter = wifi_read_packet_filter;
    fn->wifi_get_packet_filter_capabilities = wifi_get_packet_filter_capabilities;
    fn->wifi_get_roaming_capabilities = wifi_get_roaming_capabilities;
    fn->wifi_enable_firmware_roaming = wifi_enable_firmware_roaming;
    fn->wifi_configure_roaming = wifi_configure_roaming;
    fn->wifi_start_sending_offloaded_packet = wifi_start_sending_offloaded_packet;
    fn->wifi_stop_sending_offloaded_packet = wifi_stop_sending_offloaded_packet;
    ALOGV("***over init_wifi_vendor_hal_func_table***");
    return WIFI_SUCCESS;
}

static int set_prop_int32(const char* name, int value) {
  char init_value[PROPERTY_VALUE_MAX];
  int ret;

  sprintf(init_value, "%d", value);
  ret = property_set(name, init_value);
  if (ret < 0) {
    ALOGE("set_prop_int32 failed: %d", ret);
  }
  return ret;
}

static int get_prop_int32(const char* name) {
  int ret;

  ret = property_get_int32(name, -1);
  ALOGV("get_prop_int32: %d", ret);
  if (ret < 0) {
    return 0;
  }
  return ret;
}

#if (SUPPORT_FW_RELOAD == true)
/* proc fs node for Wifi fw_reload */
#define VENDOR_FW_RELOAD_PROC_NODE "/proc/mwlan/adapter0/config"

int wifi_vnd_write_fw_reload_proc(uint8_t mode) {

    int fd;
    char buffer[20] = {0};

    ALOGI("wifi_vnd_write_fw_reload_proc: fw_reload mode is %d", mode);
    snprintf(buffer, sizeof(buffer), "fw_reload=%d", mode);

    fd = open(VENDOR_FW_RELOAD_PROC_NODE, O_WRONLY);
    if (fd < 0)
    {
        ALOGE("wifi_vnd_write_fw_reload_proc: open(%s) for write failed: %s (%d)",
            VENDOR_FW_RELOAD_PROC_NODE, strerror(errno), errno);
        return -1;
    }

        if (write(fd, buffer, strlen(buffer)) < 0)
            {
                ALOGE("wifi_vnd_write_fw_reload_proc: write %s to %s failed: %s (%d)",
                        buffer, VENDOR_FW_RELOAD_PROC_NODE, strerror(errno),errno);
            }
            else
            {
                ALOGE("wifi_vnd_write_fw_reload_proc: write %s to %s\n",
			buffer, VENDOR_FW_RELOAD_PROC_NODE);
            }

    if (fd >= 0)
        close(fd);
    return 0;
}
#endif //SUPPORT_FW_RELOAD

/*Function to force interface up on IR*/
void interface_up()
{
    int sockfd, ret;
    struct ifreq ifr;

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0)
        return;
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, "wlan0", IFNAMSIZ);
    ifr.ifr_flags |= IFF_UP;

    ret = ioctl(sockfd, SIOCSIFFLAGS, &ifr);
    ALOGD("Interface UP: ioctl returned = %d",ret);
    close(sockfd);
}

int handle_driver_hang_event(struct nl_msg *msg, void *arg)
{
/*Trigger inband independant reset/FLR for firmware reload*/
#if (SUPPORT_FW_RELOAD == true)
    WifiEvent event(msg);

    int res = event.parse();
    if (res < 0) {
        ALOGE("handle_driver_hang_event: Failed to parse event: %d", res);
        return NL_SKIP;
    }

    nlattr *vendor_data =(nlattr *) (event.get_data(NL80211_ATTR_VENDOR_DATA));
    int len = event.get_vendor_data_len();
    struct nlattr *nl_attr = NULL;
    uint8_t mode;
    struct nlattr *tb_vendor[NXP_ATTR_FW_RELOAD_MAX + 1];

    ALOGE("handle_driver_hang_event: Wifi driver hang event received\n");

    if (vendor_data == NULL || len == 0) {
        ALOGE("handle_driver_hang_event: driver hang: No data");
        return NL_SKIP;
    }
    nla_parse(tb_vendor, NXP_ATTR_FW_RELOAD_MAX, vendor_data, len, NULL);

    if (!tb_vendor[NXP_ATTR_FW_RELOAD_MODE]) {
        ALOGE("handle_driver_hang_event: NXP_ATTR_FW_RELOAD_MODE not found, "
               "use default mode as SDIO-IR");
	//For backward compatibility with old driver, use default mode as SDIO-IR
        mode = FW_RELOAD_SDIO_INBAND_RESET;
    } else {
        mode = *(u8 *)nla_data(tb_vendor[NXP_ATTR_FW_RELOAD_MODE]);
    }

    ALOGI("handle_driver_hang_event: mode: %d", mode);
    wifi_vnd_write_fw_reload_proc(mode);
    interface_up();
    return NL_OK;
#endif

    return 0;
}

int handle_fw_reset_start_event(struct nl_msg *msg, void *arg)
{
    ALOGE("Firmware reset start event received.\n");
    fw_reload_in_progress = true;
    return 0;
}

int handle_fw_reset_failure_event(struct nl_msg *msg, void *arg)
{
    ALOGE("Firmware reset failure event received\n");
    return 0;
}

int handle_fw_reset_success_event(struct nl_msg *msg, void *arg)
{
    ALOGE("Firmware reset success/completed event received\n");
    int fd, r;
    char buf[1];
    int count = (POLL_FW_RESET_STATUS_TIME_MS * 1000) / POLL_DRIVER_DURATION_US;  // wait till 3000 msec

    fw_reload_in_progress = false;
    do {
        // read wifi status
        fd = open("/proc/mwlan/wifi_status", O_RDONLY);
        if (fd >= 0)
        {
            r = read(fd, buf, 1);
            if (r <= 0) {
                ALOGE("read wifi status failed, retry later");
            }
            else
            {
                if (buf[0] == '0')
                {
                    ALOGE("fw reload successful, wifi status is enabled.");
                    /*bring interface up*/
                    interface_up();
                    close(fd);
                    return 0;
                }
            }
            close(fd);
        }
        else
        {
            ALOGE("Failed to open file /proc/mwlan/wifi_status, retry later");
        }
        usleep(POLL_DRIVER_DURATION_US);
    } while(--count > 0);
    ALOGE("Timed out waiting on fw reload operation... ");
    return 0;
}

#define drv_dump_proc "/proc/mwlan/adapter0/drv_dump"
#define fw_dump_proc "/proc/mwlan/adapter0/fw_dump"
#define drv_dump_proc2 "/proc/mwlan/adapter1/drv_dump"
#define fw_dump_proc2 "/proc/mwlan/adapter1/fw_dump"
#define MAX_LEN_SINGLE_LINE 400
#define MAX_FW_DUMP 255
u32 maxFwDump;

int copy_drv_dump(const char *source, char *dest)
{
    FILE *from_file = NULL, *to_file = NULL;
    char buffer[1024];

    from_file = fopen(source, "r");
    if(from_file == NULL)
        return -1;

    to_file = fopen(dest, "w+");
    if(to_file == NULL)
    {
        fclose(from_file);
        return -1;
    }

    memset(buffer, 0, sizeof(buffer));
    while(fgets(buffer, MAX_LEN_SINGLE_LINE, from_file))
    {
        fputs(buffer, to_file);
    }
    fclose(from_file);
    fclose(to_file);
    return 0;
}

int parse_fw_dump_cfg_file(const char *source)
{
    FILE *from_file = NULL;
    char buffer[1024];
    char *token = NULL;

    from_file = fopen(source, "r");
    if(from_file == NULL) {
        maxFwDump = MAX_FW_DUMP;
        return -1;
    }
    memset(buffer, 0, sizeof(buffer));
    while (fgets(buffer, 255, from_file) != NULL) {
        if (buffer[0] == '#')
            continue;
        token = strtok(buffer, "=");
        if (token == NULL)
			continue;
        if (strcmp((const char *)token, "MAX_FW_DUMP") == 0) {
            token = strtok(NULL, "\n");
            if (token)
                maxFwDump = atoi(token);
            ALOGD("MaxFwDump: %d\n", maxFwDump);
        }
    }
    if (maxFwDump == 0)
        maxFwDump = MAX_FW_DUMP;
    fclose(from_file);
    return 0;
}


int copy_fw_dump(const char *source, char *dest)
{
    FILE *from_file = NULL, *to_file = NULL;
    char buffer[1024];
    int ret;

    from_file = fopen(source, "rb");
    if(from_file == NULL)
     return -1;

    to_file = fopen(dest, "wb");
    if(to_file == NULL)
    {
        fclose(from_file);
        return -1;
    }

    memset(buffer, 0, sizeof(buffer));
    while(1)
    {
        ret = fread(buffer, 1, 1024, from_file);
        if(ret > 0) {
            fwrite(buffer, 1, ret, to_file);
        }
        else
            break;
    }
    fclose(from_file);
    fclose(to_file);
    return 0;

}
/* function to copy dump files from /proc to /data/vendor*/
int generate_dump_files(char * dumpdir)
{
    FILE *from_file = NULL, *to_file = NULL;
    char drv_dump_file[250], fw_dump_file[250];
    char drv_dump_file2[250], fw_dump_file2[250];
    char buffer_fw[1024];

    sprintf(drv_dump_file, "%s/drv_dump", dumpdir);
    sprintf(fw_dump_file, "%s/fw_dump", dumpdir);
    sprintf(drv_dump_file2, "%s/drv_dump_2", dumpdir);
    sprintf(fw_dump_file2, "%s/fw_dump_2", dumpdir);

    if(!copy_drv_dump((const char *)drv_dump_proc, drv_dump_file))
        ALOGD("Wifi: drv dump generated successfully\n");
    if(!copy_drv_dump((const char *)drv_dump_proc2, drv_dump_file2))
        ALOGD("Wifi: drv dump2 generated successfully\n");

    if(!copy_fw_dump((const char *)fw_dump_proc, fw_dump_file))
        ALOGD("Wifi: fw dump generated successfully\n");
    if(!copy_fw_dump((const char *)fw_dump_proc2, fw_dump_file2))
        ALOGD("Wifi: fw dump2 generated successfully\n");
    return 0;
}

/*
 * handle_plink_event() - Handle PLINK statistics vendor event.
 * @msg: Netlink message containing vendor-specific data.
 * @arg: Optional context (unused).
 *
 * Current behavior:
 *   Logs that the PLINK event was received.
 *   (Placeholder: Add the logic based on Plink event)
 */

int handle_plink_event(struct nl_msg *msg, void *arg)
{

    ALOGD("Wifi driver plink  event received\n");
	/* Need to add further code/logic to handle the plinkstats data as per
	 * Vendor requirement */
    return 0;
}


int handle_dump_done_event(struct nl_msg *msg, void *arg)
{
    int rand_num;
    char dumpdir[100], dump_cfg[100];
    static u8 dump_cnt = 0;
    char fw_dump_cfg[250] = {0};
    sprintf(dump_cfg, "%s", "/vendor/etc/wifi/");
    if (dump_cnt == 0) {
        sprintf(fw_dump_cfg, "%swlan_vendor.conf", dump_cfg);
        ALOGD("dump file: %s\n", fw_dump_cfg);
        parse_fw_dump_cfg_file(fw_dump_cfg);
    }

    ALOGD("Wifi driver dump done event received\n");
    if (dump_cnt >= maxFwDump) {
        ALOGD("Wifi driver dump overflow MAX LIMIT(%d)\n", maxFwDump);
        return -1;
    }

    srand(time(0));
    rand_num = rand();
    sprintf(dumpdir, "%s%d", "/data/vendor/wifi/wifi_dumps/dump_", rand_num);
    ALOGD("Wifi driver dump %s", dumpdir);
    rand_num = mkdir(dumpdir, 0777);
    if(rand_num){
        ALOGD("Wifi dumpdir %s cant be generated \n", dumpdir);
        return -1;
    }
    if(generate_dump_files(dumpdir))
    {
        ALOGD("Wifi driver dump failed \n");
        return -1;
    }
    ALOGD("Wifi driver dump completed \n");
    dump_cnt++;
    return 0;
}

wifi_error wifi_initialize(wifi_handle *handle)
{
    struct nl_cb *cb = NULL;
    struct nl_sock *cmd_sock = NULL;
    struct nl_sock *event_sock = NULL;
    wifi_error ret = WIFI_SUCCESS;

    hal_info *info = (hal_info *)malloc(sizeof(hal_info));
    if (info == NULL) {
        ALOGE("Could not allocate hal_info");
        ret = WIFI_ERROR_OUT_OF_MEMORY;
        goto exit;
    }

    memset(info, 0, sizeof(*info));

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, info->cleanup_socks) == -1) {
        ALOGE("Could not create cleanup sockets");
        ret = WIFI_ERROR_UNKNOWN;
        goto exit;
    }

    cmd_sock = wifi_create_nl_socket(WIFI_HAL_CMD_SOCK_PORT);
    if (cmd_sock == NULL) {
        ALOGE("Could not create handle");
        ret = WIFI_ERROR_UNKNOWN;
        goto exit;
    }

    event_sock = wifi_create_nl_socket(WIFI_HAL_EVENT_SOCK_PORT);
    if (event_sock == NULL) {
        ALOGE("Could not create handle");
        ret = WIFI_ERROR_UNKNOWN;
        goto exit;
    }

    cb = nl_socket_get_cb(event_sock);
    if (cb == NULL) {
        ret = WIFI_ERROR_UNKNOWN;
        goto exit;
    }

    ALOGV("cb->refcnt = %d\n", cb->cb_refcnt);
    nl_cb_set(cb, NL_CB_SEQ_CHECK, NL_CB_CUSTOM, internal_no_seq_check, info);
    nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, internal_valid_message_handler, info);
    nl_cb_put(cb);

    info->cmd_sock = cmd_sock;
    info->event_sock = event_sock;
    info->clean_up = false;
    info->in_event_loop = false;

    info->event_cb = (cb_info *)malloc(sizeof(cb_info) * DEFAULT_EVENT_CB_SIZE);
    if (info->event_cb == NULL) {
        ALOGE("Could not allocate event_cb");
        ret = WIFI_ERROR_OUT_OF_MEMORY;
        goto exit;
    }
    info->alloc_event_cb = DEFAULT_EVENT_CB_SIZE;
    info->num_event_cb = 0;

    info->cmd = (cmd_info *)malloc(sizeof(cmd_info) * DEFAULT_CMD_SIZE);
    if (info->cmd == NULL) {
        ALOGE("Could not allocate cmd info");
        ret = WIFI_ERROR_OUT_OF_MEMORY;
        goto exit;
    }
    info->alloc_cmd = DEFAULT_CMD_SIZE;
    info->num_cmd = 0;

    info->nl80211_family_id = genl_ctrl_resolve(cmd_sock, "nl80211");
    if (info->nl80211_family_id < 0) {
        ALOGE("Could not resolve nl80211 familty id");
        ret = WIFI_ERROR_UNKNOWN;
        goto exit;
    }

    pthread_mutex_init(&info->cb_lock, NULL);

    *handle = (wifi_handle) info;

    wifi_add_membership(*handle, "scan");
    wifi_add_membership(*handle, "mlme");
    wifi_add_membership(*handle, "regulatory");
    wifi_add_membership(*handle, "vendor");

    ret = wifi_init_interfaces(*handle);
    if (ret != WIFI_SUCCESS) {
        ALOGE("wifi_init_interfaces Failed");
        pthread_mutex_destroy(&info->cb_lock);
        ret = WIFI_ERROR_UNKNOWN;
        goto exit;
    }

    //Get Driver interface version for vhal <-> driver compatibility check
    ret = wifi_get_driver_interface_version(info);

    ret = wifi_start_wake_reason_cnt(info);
    if (ret != WIFI_SUCCESS) {
        ALOGE("Initializing Wake Reason Event Handler Failed");
        pthread_mutex_destroy(&info->cb_lock);
        ret = WIFI_ERROR_UNKNOWN;
        goto exit;
    }

    srand(getpid());

    wifi_register_vendor_handler(*handle,
           MARVELL_OUI, NXP_EVENT_DRIVER_HANG, &handle_driver_hang_event,  NULL);

    wifi_register_vendor_handler(*handle,
           MARVELL_OUI, NXP_EVENT_DUMP_DONE, &handle_dump_done_event,  NULL);

	//Register PLINK statistics vendor event handler.
	wifi_register_vendor_handler(*handle,
		MARVELL_OUI,NXP_EVENT_PLINK_STATS, &handle_plink_event,  NULL);

    wifi_register_vendor_handler(*handle,
           MARVELL_OUI, NXP_EVENT_FW_RESET_SUCCESS, &handle_fw_reset_success_event,  NULL);

    wifi_register_vendor_handler(*handle,
           MARVELL_OUI, NXP_EVENT_FW_RESET_FAILURE, &handle_fw_reset_failure_event,  NULL);

    wifi_register_vendor_handler(*handle,
           MARVELL_OUI, NXP_EVENT_FW_RESET_START, &handle_fw_reset_start_event,  NULL);

    ALOGD("Initialized Wifi HAL Successfully; vendor cmd = %d", NL80211_CMD_VENDOR);
    ALOGD("Wifi HAL version : %s",WIFI_HAL_VERSION);
    ALOGD("Resetting %s property", PROP_VENDOR_TRIGGER_PDN);
    set_prop_int32(PROP_VENDOR_TRIGGER_PDN, 0);
    ALOGD("Setting %s property", PROP_VENDOR_START_CSI_DAEMON);
    set_prop_int32(PROP_VENDOR_START_CSI_DAEMON, 1);
exit:
    if (ret != WIFI_SUCCESS) {
        if (event_sock)
            nl_socket_free(event_sock);
        if (cmd_sock)
            nl_socket_free(cmd_sock);
        if (info) {
            if (info->cmd) free(info->cmd);
            if (info->event_cb) free(info->event_cb);
            free(info);
        }
    }

    return ret;
}

wifi_error wifi_wait_for_driver_ready(void)
{

    // This function will wait to make sure basic client netdev is created
    // Function times out after 20 seconds
    int count = (POLL_DRIVER_MAX_TIME_MS * 1000) / POLL_DRIVER_DURATION_US;
    FILE *fd;

    do {
        if ((fd = fopen("/sys/class/net/wlan0", "r")) != NULL) {
            fclose(fd);
#if defined(NXP_POST_RECOVERY_SCRIPT)
	    //execute init script command
	    if ((fd = fopen("/vendor/bin/wifi_init.sh", "r")) != NULL) {
                ALOGI("%s: init/post-recovery script file present, set %s property",
                        __FUNCTION__, PROP_VENDOR_WIFI_INIT_CONF);
		//set prop
                set_prop_int32(PROP_VENDOR_WIFI_INIT_CONF, 1);

		//wait for script to complete. Propety is reset at the end of init/post-recovery script
		while(get_prop_int32(PROP_VENDOR_WIFI_INIT_CONF) != 0) {
		    usleep(100000); //100ms
                }
                ALOGI("%s: init/post-recovery script execution completed", __FUNCTION__);
	    } else {
                ALOGI("%s: initt/post-recovery script is not available", __FUNCTION__);
            }
#endif //NXP_POST_RECOVERY_SCRIPT
            return WIFI_SUCCESS;
        }
        usleep(POLL_DRIVER_DURATION_US);
    } while(--count > 0);

    ALOGE("Timed out waiting on Driver ready ... ");
    return WIFI_ERROR_TIMED_OUT;
}



static int wifi_add_membership(wifi_handle handle, const char *group)
{
    hal_info *info = getHalInfo(handle);

    int id = wifi_get_multicast_id(handle, "nl80211", group);
    if (id < 0) {
        ALOGE("Could not find group %s", group);
        return id;
    }

    int ret = nl_socket_add_membership(info->event_sock, id);
    if (ret < 0) {
        ALOGE("Could not add membership to group %s", group);
    }

    ALOGV("Successfully added membership for group %s", group);
    return ret;
}

static void internal_cleaned_up_handler(wifi_handle handle)
{
    hal_info *info = getHalInfo(handle);
    wifi_cleaned_up_handler cleaned_up_handler = info->cleaned_up_handler;

    if (info->cmd_sock != 0) {
        close(info->cleanup_socks[0]);
        close(info->cleanup_socks[1]);
        nl_socket_free(info->cmd_sock);
        nl_socket_free(info->event_sock);
        info->cmd_sock = NULL;
        info->event_sock = NULL;
    }

    (*cleaned_up_handler)(handle);
    pthread_mutex_destroy(&info->cb_lock);
    free(info);

    ALOGV("Internal cleanup completed");
}

void wifi_cleanup(wifi_handle handle, wifi_cleaned_up_handler handler)
{
    hal_info *info = getHalInfo(handle);
    char ack[1];

    if (fw_reload_in_progress == true) {
        CHECK(0) << "fw_reload in progress, restart vhal to trigger Framework WifiselfRecovery";
    }
    info->cleaned_up_handler = handler;
    info->clean_up = true;

    //unregister nxp specific event handler
    ALOGD("wifi_cleanup: unregister NXP specific event handler");
    wifi_unregister_vendor_handler(handle,
           MARVELL_OUI, NXP_EVENT_DRIVER_HANG);

    wifi_unregister_vendor_handler(handle,
           MARVELL_OUI, NXP_EVENT_DUMP_DONE);

    wifi_unregister_vendor_handler(handle,
           MARVELL_OUI, NXP_EVENT_FW_RESET_SUCCESS);

    wifi_unregister_vendor_handler(handle,
           MARVELL_OUI, NXP_EVENT_FW_RESET_FAILURE);

    wifi_unregister_vendor_handler(handle,
           MARVELL_OUI, NXP_EVENT_FW_RESET_START);

    /* wifi event handler(wifi_event_loop()) and wifi_cleanup() runs in two different threads.
     * If wifi_event_loop() is in middle of processing the event received from driver
     * (i.e event received just before info->clean_up is set to true.),
     * wait for current event handling complete.
     */
    // Send Termination signal to event handler
    if (write(info->cleanup_socks[0], "T", 1) < 1) {
        ALOGE("could not write to cleanup socket");
    } else {
        // Wait for Ack
        if (read(info->cleanup_socks[0], ack, 1) < 1) {
            ALOGE("Failed to read ack on cleanup socket");
        }
    }
    // Safe to free resources
    pthread_mutex_lock(&info->cb_lock);

    int bad_commands = 0;

    while (info->num_cmd > bad_commands) {
        int num_cmd = info->num_cmd;
        cmd_info *cmdi = &(info->cmd[bad_commands]);
        WifiCommand *cmd = cmdi->cmd;
        if (cmd != NULL) {
            pthread_mutex_unlock(&info->cb_lock);
            cmd->cancel();
            /* release reference added when command is saved */
            cmd->releaseRef();
            pthread_mutex_lock(&info->cb_lock);
            if (num_cmd == info->num_cmd) {
                bad_commands++;
            }
        }
    }

    for (int i = 0; i < info->num_event_cb; i++) {
        cb_info *cbi = &(info->event_cb[i]);
        ALOGD("Leaked event handler %p:%p for vendor:  0x%0x and subcmd 0x%0x at %d",
              cbi->cb_arg, cbi->cb_func, cbi->vendor_id, cbi->vendor_subcmd, i);
    }

    pthread_mutex_unlock(&info->cb_lock);
    WLAN_DRIVER_WAKE_REASON_CNT *wake_reason_stat = NULL;
    wake_reason_stat = info->wifi_wake_reason_cnt;
    free(wake_reason_stat->cmd_event_wake_cnt);
    wake_reason_stat->cmd_event_wake_cnt = NULL;
    free(wake_reason_stat->driver_fw_local_wake_cnt);
    wake_reason_stat->driver_fw_local_wake_cnt = NULL;
    free(info->wifi_wake_reason_cnt);
    info->wifi_wake_reason_cnt = NULL;
	
    if(info->pkt_fate_stats) {
        free(info->pkt_fate_stats);
        info->pkt_fate_stats = NULL;
    }
		

    ALOGV("Wifi cleanup completed\n");
    if (get_prop_int32(PROP_VENDOR_TRIGGER_PDN)) {
        wifi_wait_for_driver_ready();
        LOG_ALWAYS_FATAL("%s is set. Triggering WiFi service restart..",
                         PROP_VENDOR_TRIGGER_PDN);
    }
}

static int internal_pollin_handler(wifi_handle handle)
{
    hal_info *info = getHalInfo(handle);
    struct nl_cb *cb = nl_socket_get_cb(info->event_sock);
    int res = nl_recvmsgs(info->event_sock, cb);
    nl_cb_put(cb);
    return res;
}

/* Run event handler */
void wifi_event_loop(wifi_handle handle)
{
    hal_info *info = getHalInfo(handle);
    if (info->in_event_loop) {
        return;
    } else {
        info->in_event_loop = true;
    }

    pollfd pfd[2];
    memset(&pfd[0], 0, sizeof(pollfd) * 2);

    pfd[0].fd = nl_socket_get_fd(info->event_sock);	
    pfd[0].events = POLLIN;
    pfd[1].fd = info->cleanup_socks[1];
    pfd[1].events = POLLIN;
    char buf[2048];
    /* TODO: Add support for timeouts */

    do {
        int timeout = -1;                   /* Infinite timeout */
        pfd[0].revents = 0;
        pfd[1].revents = 0;
        int result = poll(pfd, 2, timeout);
        if (result < 0) {
            ALOGE("Error polling socket");
        } else if (pfd[0].revents & POLLERR) {
            ALOGE("POLL Error; error no = %d", errno);
            int result2 = read(pfd[0].fd, buf, sizeof(buf));
            ALOGE("Read after POLL returned %d, error no = %d", result2, errno);
        } else if (pfd[0].revents & POLLHUP) {
            ALOGE("Remote side hung up");
            break;
        } else if (pfd[0].revents & POLLIN) {
            internal_pollin_handler(handle);
        } else if (pfd[1].revents & POLLIN) {
            ALOGD("Got a signal to exit!!!");
            int result2 = read(pfd[1].fd, buf, sizeof(buf));
            ALOGV("Read after POLL returned %d, error no = %d", result2, errno);
            //Send acknowledgment to wifi_cleanup
            if (write(info->cleanup_socks[1], "a", 1) < 1) {  // 'a' for ack
                ALOGE("could not write ack to cleanup socket");
            }
            break;
        } else {
            ALOGE("Unknown event - %0x, %0x", pfd[0].revents, pfd[1].revents);
        }
    } while (!info->clean_up);

    internal_cleaned_up_handler(handle);
}

///////////////////////////////////////////////////////////////////////////////////////

static int internal_no_seq_check(struct nl_msg *msg, void *arg)
{
    return NL_OK;
}

static int internal_valid_message_handler(nl_msg *msg, void *arg)
{

    wifi_handle handle = (wifi_handle)arg;
    hal_info *info = getHalInfo(handle);
    bool dispatched = false;
    WifiEvent event(msg);
    int res = event.parse();
    if (res < 0) {
        ALOGE("Failed to parse event: %d", res);
        return NL_SKIP;
    }

    int cmd = event.get_cmd();
    uint32_t vendor_id = 0;
    int subcmd = 0;
    if (cmd == NL80211_CMD_VENDOR) {
        vendor_id = event.get_u32(NL80211_ATTR_VENDOR_ID);
        subcmd = event.get_u32(NL80211_ATTR_VENDOR_SUBCMD);
        ALOGV("event received %s, vendor_id = 0x%0x, subcmd = 0x%0x",
                event.get_cmdString(), vendor_id, subcmd);
    } else {
        ALOGV("event received %s", event.get_cmdString());
    }

    pthread_mutex_lock(&info->cb_lock);

    for (int i = 0; i < info->num_event_cb; i++) {
        if (cmd == info->event_cb[i].nl_cmd) {
            if (cmd == NL80211_CMD_VENDOR
                && ((vendor_id != info->event_cb[i].vendor_id)
                || (subcmd != info->event_cb[i].vendor_subcmd)))
            {
                /* event for a different vendor, ignore it */
                continue;
            }
            cb_info *cbi = &(info->event_cb[i]);
            nl_recvmsg_msg_cb_t cb_func = cbi->cb_func;
            void *cb_arg = cbi->cb_arg;
            WifiCommand *cmd = (WifiCommand *)cbi->cb_arg;
            if (cmd != NULL) {
                cmd->addRef();
            }
            pthread_mutex_unlock(&info->cb_lock);
            (*cb_func)(msg, cb_arg);
            if (cmd != NULL) {
                cmd->releaseRef();
            }
            return NL_OK;
        }
    }

    pthread_mutex_unlock(&info->cb_lock);
    return NL_OK;
}

///////////////////////////////////////////////////////////////////////////////////////

class GetMulticastIdCommand : public WifiCommand
{
private:
    const char *mName;
    const char *mGroup;
    int   mId;
public:
    GetMulticastIdCommand(wifi_handle handle, const char *name, const char *group)
        : WifiCommand("GetMulticastIdCommand", handle, 0)
    {
        mName = name;
        mGroup = group;
        mId = -1;
    }

    int getId() {
        return mId;
    }

    virtual int create() {
        int nlctrlFamily = genl_ctrl_resolve(mInfo->cmd_sock, "nlctrl");
        ALOGV("ctrl family = %d", nlctrlFamily);
        int ret = mMsg.create(nlctrlFamily, CTRL_CMD_GETFAMILY, 0, 0);
        if (ret < 0) {
            return ret;
        }
        ret = mMsg.put_string(CTRL_ATTR_FAMILY_NAME, mName);
        return ret;
    }

    virtual int handleResponse(WifiEvent& reply) {

        struct nlattr **tb = reply.attributes();
        struct genlmsghdr *gnlh = reply.header();
        struct nlattr *mcgrp = NULL;
        int i;

        if (!tb[CTRL_ATTR_MCAST_GROUPS]) {
            ALOGE("No multicast groups found");
            return NL_SKIP;
        } else {
            ALOGV("Multicast groups attr size = %d", nla_len(tb[CTRL_ATTR_MCAST_GROUPS]));
        }

        for_each_attr(mcgrp, tb[CTRL_ATTR_MCAST_GROUPS], i) {

            struct nlattr *tb2[CTRL_ATTR_MCAST_GRP_MAX + 1];
            nla_parse(tb2, CTRL_ATTR_MCAST_GRP_MAX, (nlattr *)nla_data(mcgrp),
                nla_len(mcgrp), NULL);
            if (!tb2[CTRL_ATTR_MCAST_GRP_NAME] || !tb2[CTRL_ATTR_MCAST_GRP_ID]) {
                continue;
            }

            char *grpName = (char *)nla_data(tb2[CTRL_ATTR_MCAST_GRP_NAME]);
            int grpNameLen = nla_len(tb2[CTRL_ATTR_MCAST_GRP_NAME]);

            if (strncmp(grpName, mGroup, grpNameLen) != 0)
                continue;

            mId = nla_get_u32(tb2[CTRL_ATTR_MCAST_GRP_ID]);
            break;
        }

        return NL_SKIP;
    }

};

class SetScanningMacOui : public WifiCommand {
private:
    byte *Oui;

public:
    SetScanningMacOui(wifi_interface_handle handle, oui scan_oui)
        : WifiCommand("SetScanningMacOui", handle, 0)
    {
        Oui = scan_oui;
    }

    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_SCAN_MAC_OUI);
        if (ret < 0) {
            ALOGE("Failed to create message to set scanning mac oui - %d", ret);
            return ret;
        }
        nlattr *data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
        ret = mMsg.put(NXP_ATTR_SET_SCAN_MAC_OUI, Oui, MAC_OUI_LEN);
        if (ret < 0) {
            return ret;
        }
        mMsg.attr_end(data);
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply) {
        return NL_SKIP;
    }
};

class SetNodfsFlag : public WifiCommand {
private:
    u32 nodFs;

public:
    SetNodfsFlag(wifi_interface_handle handle, u32 nodfs)
        : WifiCommand("SetNodfsFlag", handle, 0) 
    {
        nodFs = nodfs;
    }
    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_SET_NODFS_FLAG);
        if (ret < 0) {
            ALOGE("Failed to create message to set nodfs flag - %d", ret);
            return ret;
        }

        nlattr *data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
        ret = mMsg.put_u32(NXP_ATTR_NODFS, nodFs);
        if (ret < 0) {
             ALOGE("Failed to put nodfs flag");
             return ret;
        }

        mMsg.attr_end(data);
        return WIFI_SUCCESS;
    }
};


class SetCountryCodeCommand : public WifiCommand {
private:
    const char *mCountryCode;

public:
    SetCountryCodeCommand(wifi_interface_handle handle, const char *country_code)
        : WifiCommand("SetCountryCodeCommand", handle, 0) 
    {
        mCountryCode = country_code;
    }
    virtual int create() {
        int ret;
        ret = mMsg.create(NL80211_CMD_REQ_SET_REG);
        if (ret < 0) {
             ALOGE("Can't create message to send to driver - %d", ret);
             return ret;
        }
        ret = mMsg.put_string(NL80211_ATTR_REG_ALPHA2, mCountryCode);
        if (ret < 0) {
            return ret;
        }
        return WIFI_SUCCESS;
    }
};

class RSSIMonitorControl : public WifiCommand {
private:
    s8 maxRSSI;
    s8 minRSSI;
    wifi_rssi_event_handler handler;
    s8 currRSSI;
    u8 BSSID[6];

public:
    RSSIMonitorControl(wifi_request_id id, wifi_interface_handle handle,
                             s8 max_rssi, s8 min_rssi, wifi_rssi_event_handler eh)
        : WifiCommand("RSSIMonitorControl", handle, id)
    {
        maxRSSI = max_rssi;
        minRSSI = min_rssi;
        handler = eh;
        currRSSI = 0;
        memset(BSSID, 0, sizeof(BSSID));
    }

    RSSIMonitorControl(wifi_request_id id, wifi_interface_handle handle)
        : WifiCommand("RSSIMonitorControl", handle, id)
    {
        maxRSSI = 0;
        minRSSI = 0;
        //handler.on_rssi_threshold_breached = NULL;
        memset(&handler, 0, sizeof(handler));
        currRSSI = 0;
        memset(BSSID, 0, sizeof(BSSID));
    }

    int createRequest(WifiRequest& request) {
        u32 enable = 1;
        int result = request.create(MARVELL_OUI, NXP_SUBCMD_RSSI_MONITOR);
        if (result < 0) {
            ALOGE("Failed to create message to start RSSI monitor - %d", result);
            return result;
        }

        nlattr *data = request.attr_start(NL80211_ATTR_VENDOR_DATA);
        result = request.put_s8(NXP_ATTR_RSSI_MONITOR_MAX_RSSI, maxRSSI);
        if (result < 0) {
            return result;
        }
        result = request.put_s8(NXP_ATTR_RSSI_MONITOR_MIN_RSSI, minRSSI);
        if (result < 0) {
            return result;
        }
        result = request.put_u32(NXP_ATTR_RSSI_MONITOR_CONTROL, enable);
        if (result < 0) {
            return result;
        }
        request.attr_end(data);
        return WIFI_SUCCESS;
    }

    int createTeardownRequest(WifiRequest &request, s8 max_rssi, s8 min_rssi) {
        u32 disable = 0;
        int result = request.create(MARVELL_OUI, NXP_SUBCMD_RSSI_MONITOR);
        if(result < 0) {
            return result;
        }

        nlattr *data = request.attr_start(NL80211_ATTR_VENDOR_DATA);
        result = request.put_s8(NXP_ATTR_RSSI_MONITOR_MAX_RSSI, maxRSSI);
        if (result < 0) {
            return result;
        }
        result = request.put_s8(NXP_ATTR_RSSI_MONITOR_MIN_RSSI, minRSSI);
        if (result < 0) {
            return result;
        }
        result = request.put_u32(NXP_ATTR_RSSI_MONITOR_CONTROL, disable);
        if (result < 0) {
            return result;
        }
        request.attr_end(data);
        return WIFI_SUCCESS;

    }
    int start() {
        WifiRequest request(familyId(), ifaceId());
        int result = createRequest(request);
        if (result < 0) {
            return result;
        }
        result = requestResponse(request);
        if (result < 0) {
            ALOGE("Failed to set RSSI Monitor, result = %d", result);
            return result;
        }
        result = registerVendorHandler(MARVELL_OUI, NXP_EVENT_RSSI_MONITOR);
        if (result < 0) {
            ALOGE("Failed to register handler");
            unregisterVendorHandler(MARVELL_OUI, NXP_EVENT_RSSI_MONITOR);
            return result;
        }
        return WIFI_SUCCESS;
    }

    virtual int cancel_specific(s8 max_rssi, s8 min_rssi) {

        WifiRequest request(familyId(), ifaceId());
        int result = createTeardownRequest(request, 0, 0);
        if (result != WIFI_SUCCESS) {
            ALOGE("failed to create request; result = %d", result);
        } else {
            result = requestResponse(request);
            if (result != WIFI_SUCCESS) {
                ALOGE("failed to stop RSSI monitoring = %d", result);
            }
        }
        unregisterVendorHandler(MARVELL_OUI, NXP_EVENT_RSSI_MONITOR);
        return NL_OK;
    }

    virtual int handleResponse(WifiEvent& reply) {
        /* Nothing to do on response! */
        return NL_SKIP;
    }

   virtual int handleEvent(WifiEvent& event) {

       if (event.get_cmd() != NL80211_CMD_VENDOR) {
           ALOGE("Ignoring reply with cmd = %d", event.get_cmd());
           return NL_SKIP;
       }

       nlattr *vendor_data =(nlattr *) (event.get_data(NL80211_ATTR_VENDOR_DATA));
       int len = event.get_vendor_data_len();
       int event_id = event.get_vendor_subcmd();
       struct nlattr *nl_attr = NULL;
       s8 tmp_rssi = 0;

       if (vendor_data == NULL || len == 0) {
           ALOGE("RSSI monitor: No data");
           return NL_SKIP;
       }
       
       if(event_id == NXP_EVENT_RSSI_MONITOR){
           struct nlattr *tb_vendor[NXP_ATTR_RSSI_MONITOR_MAX + 1];
           nla_parse(tb_vendor, NXP_ATTR_RSSI_MONITOR_MAX, vendor_data, len, NULL);
           if(!tb_vendor[NXP_ATTR_RSSI_MONITOR_CUR_RSSI]){
               ALOGE("NXP_ATTR_RSSI_MONITOR_CUR_RSSI not found\n");
               return NL_SKIP;
           }
           nl_attr = tb_vendor[NXP_ATTR_RSSI_MONITOR_CUR_RSSI];
           tmp_rssi = *((s8 *)(void *)nl_attr + 4);
           currRSSI = *(s8 *)(tb_vendor[NXP_ATTR_RSSI_MONITOR_CUR_RSSI]);
           if(!tb_vendor[NXP_ATTR_RSSI_MONITOR_CUR_BSSID]){
               ALOGE("NXP_ATTR_RSSI_MONITOR_CUR_BSSID not found\n");
               return NL_SKIP;
           }
           if(nla_len(tb_vendor[NXP_ATTR_RSSI_MONITOR_CUR_BSSID]) != sizeof(*BSSID)){
               ALOGE("Invalid mac addr length\n");
               return NL_SKIP;
           }
           memcpy(BSSID,(u8*)nla_data(tb_vendor[NXP_ATTR_RSSI_MONITOR_CUR_BSSID]), sizeof(*BSSID));
           if (*handler.on_rssi_threshold_breached) {
               (*handler.on_rssi_threshold_breached)(id(), BSSID, currRSSI);
           } else {
               ALOGE("No RSSI monitor handler registered");
           }
          return NL_OK;
       }
       return NL_OK;
    }

};

class GetSupportedFeatureSet : public WifiCommand {
private:
    feature_set *featureSet;

public:
    GetSupportedFeatureSet(wifi_interface_handle handle, feature_set *set)
    : WifiCommand("GetSupportedFeatureSet", handle, 0)
    {
        featureSet = set;
    }

    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_GET_SUPPORTED_FEATURE_SET);
        if (ret < 0){
            ALOGE("Failed to create message to get supported feature set - %d", ret);
            return ret;
        }
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply) {
        if (reply.get_cmd() != NL80211_CMD_VENDOR) {
            ALOGE("Ignoring reply with cmd = %d", reply.get_cmd());
            return NL_SKIP;
        }
        nlattr *vendor_data = (nlattr *)reply.get_data(NL80211_ATTR_VENDOR_DATA);
        int len = reply.get_vendor_data_len();
        if (vendor_data == NULL || len == 0) {
            ALOGE("Error! No data in command response");
            return NL_SKIP;
        }
        struct nlattr *tb_vendor[NXP_ATTR_WIFI_COMMON_MAX + 1];
        nla_parse(tb_vendor, NXP_ATTR_WIFI_COMMON_MAX, vendor_data, len, NULL);
        if(!tb_vendor[NXP_ATTR_SUPPORTED_FEATURE_SET]){
            ALOGE("NXP_ATTR_SUPPORTED_FEATURE_SET not found");
            return WIFI_ERROR_INVALID_ARGS;
        }
        if (is_driver_interface_version_atleast(mInfo, 2)) {
            *featureSet = nla_get_u64(tb_vendor[NXP_ATTR_SUPPORTED_FEATURE_SET]);
            ALOGD("supported feature set received from driver : %lx", *featureSet);
        } else {
            *featureSet = nla_get_u32(tb_vendor[NXP_ATTR_SUPPORTED_FEATURE_SET]);
             ALOGD("supported feature set received from driver : %lx", *featureSet);
        }

        return NL_OK;
    }
};

class GetConcurrencyMatrix : public WifiCommand 
{
private:
    int setMax;
    feature_set *Set;
    int *setSize;

public:
    GetConcurrencyMatrix(wifi_interface_handle handle, int set_size_max,
                                feature_set *set, int *set_size)
    : WifiCommand("GetConcurrencyMatrix", handle,0)
    {
        setMax = set_size_max;
        Set = set;
        setSize = set_size;
    }

    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_GET_CONCURRENCY_MATRIX);
        if (ret < 0) {
            ALOGE("Failed to create message to get concurrency matrix - %d", ret);
            return ret;
        }
        nlattr *data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
        ret = mMsg.put_u32(NXP_ATTR_CONCURRENCY_MATRIX_SET_SIZE_MAX, setMax);
        if (ret < 0) {
            return ret;
        }
        mMsg.attr_end(data);
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply) {
        if (reply.get_cmd() != NL80211_CMD_VENDOR) {
            ALOGE("Ignoring reply with cmd = %d", reply.get_cmd());
            return NL_SKIP;
        }
        nlattr *vendor_data = (nlattr *)reply.get_data(NL80211_ATTR_VENDOR_DATA);
        int len = reply.get_vendor_data_len();
        if (vendor_data == NULL || len == 0) {
            ALOGE("Error! No data in command response");
            return NL_SKIP;
        }
        struct nlattr *tb_vendor[NXP_ATTR_WIFI_COMMON_MAX + 1];
        nla_parse(tb_vendor, NXP_ATTR_WIFI_COMMON_MAX, vendor_data, len, NULL);
        if(!tb_vendor[NXP_ATTR_CONCURRENCY_MATRIX_SET_SIZE]){
            ALOGE("NXP_ATTR_CONCURRENCY_MATRIX_SET_SIZE not found");
            return WIFI_ERROR_INVALID_ARGS;
        }
        *setSize = nla_get_u32(tb_vendor[NXP_ATTR_CONCURRENCY_MATRIX_SET_SIZE]);
        if(!tb_vendor[NXP_ATTR_CONCURRENCY_MATRIX_SET]){
            ALOGE("NXP_ATTR_CONCURRENCY_MATRIX_SET not found");
            return WIFI_ERROR_INVALID_ARGS;
        }
        memcpy(Set,(nlattr *) tb_vendor[NXP_ATTR_CONCURRENCY_MATRIX_SET], *setSize);
        return NL_OK;
    }
};

class ConfigureNdOffLoad : public WifiCommand {
private:
    u8 Enable;

public:
    ConfigureNdOffLoad(wifi_interface_handle iface, u8 enable)
    : WifiCommand("ConfigureNdOffLoad", iface, 0) 
    {
        Enable = enable;
    }
    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_CONFIGURE_ND_OFFLOAD);
        if (ret < 0) {
            ALOGE("Failed to create message to configure nd offload - %d", ret);
            return ret;
        }
        nlattr *data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
        ret = mMsg.put_u8(NXP_ATTR_ND_OFFLOAD_CONTROL, Enable);
        if (ret < 0) {
            return ret;
        }
        mMsg.attr_end(data);
        return WIFI_SUCCESS;
    }
};


class ReadPacketFilterDataCommand : public WifiCommand {
 private:
  // Keep API surface; offset not used with Google APF read
  u32 mSrcOffset;
  u8 *mHostDst;
  u32 mLength;
 public:
  ReadPacketFilterDataCommand(wifi_interface_handle handle,
                              u32 src_offset, u8 *host_dst, u32 length)
      : WifiCommand("ReadPacketFilterDataCommand", handle, 0),
 

        mSrcOffset(src_offset),
        mHostDst(host_dst),
        mLength(length) {}
  int createSetupRequest(WifiRequest &request) {
    int ret = request.create(MARVELL_OUI, NXP_SUBCMD_READ_PACKET_FILTER_DATA);
    if (ret < 0) {
      ALOGE("Can't create APF read message - %d", ret);
      return ret;
    }
    struct nlattr *data = request.attr_start(NL80211_ATTR_VENDOR_DATA);
    request.attr_end(data);
    return WIFI_SUCCESS;
  }
  int start() {
    WifiRequest request(familyId(), ifaceId());
    int result = createSetupRequest(request);
    if (result != WIFI_SUCCESS) {
      return result;
    }
    result = requestResponse(request);
    if (result < 0) {
      ALOGE("%s: requestResponse() error: %d", __FUNCTION__, result);
      if (result == -ENOTSUP) return WIFI_ERROR_NOT_SUPPORTED;
      return result;
    }
    return WIFI_SUCCESS;
  }
  int handleResponse(WifiEvent &reply) override {
    struct nlattr *vendor_data = reply.get_attribute(NL80211_ATTR_VENDOR_DATA);
    if (!vendor_data) {
      ALOGE("APF read: no vendor data; ignoring");
      return NL_SKIP;
    }
    // Parse APF response like the working HAL: PROGRAM + PROGRAM_LEN
    for (nl_iterator it(vendor_data); it.has_next(); it.next()) {
      if (it.get_type() == NXP_ATTR_PACKET_FILTER_PROGRAM) {
        u8 *buf = (u8 *)it.get_data();
        // Copy min(requested, provided) to avoid overflow

        int data_len = it.get_len();
        int copy_len = (data_len < (int)mLength) ? data_len : (int)mLength;

        memcpy(mHostDst, buf, copy_len);
      } else if (it.get_type() == NXP_ATTR_PACKET_FILTER_MAX_LEN) {
        int apf_len = it.get_u32();
      } else {
        // Ignore other attributes
      }
    }
    return NL_OK;
  }  
};

wifi_error wifi_read_packet_filter(wifi_interface_handle handle, u32 src_offset, u8 *host_dst, u32 length) {

    if (host_dst == NULL || length == 0) {
        ALOGE("Error! Invalid arguments");
        return WIFI_ERROR_INVALID_ARGS;
    }
    // Stack allocation avoids new/delete and incomplete-type issues
    ReadPacketFilterDataCommand cmd(handle, src_offset, host_dst, length);
    int ret = cmd.start();
    return (wifi_error)ret;
}
class SetPacketFilterCommand : public WifiCommand {
private:
    u32 mLen;
    char* mProgram;

public:
    SetPacketFilterCommand(wifi_interface_handle iface, const u8* program, 
                                   u32 len)
    : WifiCommand("SetPacketFilterCommand", iface, 0)
    {
        mProgram = (char *)program;
        mLen = len;
    }

virtual int create() {
    int ret = 0;
    nlattr *data = nullptr;

    if (!mProgram) {
        ALOGE("APF: mProgram is null");
        return -EINVAL;
    }
    if (mLen <= 0) {
        ALOGE("APF: invalid mLen=%d", mLen);
        return -EINVAL;
    }


    if (mLen > NL_MSG_DEFAULT_LEN) {
        ret = mMsg.create_custom_len(MARVELL_OUI, NXP_SUBCMD_SET_PACKET_FILTER, NL_MSG_MAX_LEN);
    } else {
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_SET_PACKET_FILTER);
    }
    if (ret < 0) {
        ALOGE("APF: create() failed ret=%d (errno=%d)", ret, errno);
        return ret;
    }

    data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
    if (!data) {
        ALOGE("APF: attr_start(NL80211_ATTR_VENDOR_DATA) failed");
        return -ENOMEM;
    }

    // Send total length as U32
    ret = mMsg.put_u32(NXP_ATTR_PACKET_FILTER_TOTAL_LENGTH, (uint32_t)mLen);
    if (ret < 0) {
        ALOGE("APF: put_u32(TOTAL_LENGTH=%d) failed ret=%d (errno=%d)", mLen, ret, errno);
        goto exit;
    }

    // Send program as binary blob (NOT string)
    ret = mMsg.put(NXP_ATTR_PACKET_FILTER_PROGRAM,
                   const_cast<void*>(static_cast<const void*>(mProgram)),
                   static_cast<unsigned>(mLen));
    if (ret < 0) {
        goto exit;
    }

exit:
    mMsg.attr_end(data);
    if (ret < 0) {
        ALOGE("APF: create() failed ret=%d", ret);
        return ret;
    }
    return WIFI_SUCCESS;
}

};

class GetPacketFilterCapaCommand : public WifiCommand {
private: 
    u32 *mVersion;
    u32 *mMax_len;

public:
    GetPacketFilterCapaCommand(wifi_interface_handle handle,
                                         u32 *version, u32 *max_len)
    : WifiCommand("GetPacketFilterCapaCommand", handle, 0)
    {
        mVersion = version;
        mMax_len = max_len;
    }

    virtual int createSetupRequest(WifiRequest &request) {
        int ret = 0;
        ret = request.create(MARVELL_OUI,NXP_SUBCMD_GET_PACKET_FILTER_CAPA);
        if(ret < 0){
            ALOGE("Can't create message to send to driver - %d", ret);
            return ret;
        }
        return WIFI_SUCCESS;
    }

    int start() {
        WifiRequest request(familyId(), ifaceId());
        int result = 0;
        result = createSetupRequest(request);
        if (result != WIFI_SUCCESS) {
            ALOGE("failed to create request; result = %d", result);
            return result;
        }

        result = requestResponse(request);
        if (result < 0) {
            ALOGE("%s: requestResponse() error: %d", __FUNCTION__, result);
            if (result == -ENOTSUP) {
                /* Packet filtering is not supported currently, so return version
                            * and length as 0
                            */
                ALOGE("Packet filtering is not supported");
                *mVersion = 0;
                *mMax_len = 0;
                result = WIFI_SUCCESS;
            } else {
                ALOGE("Failed to get packet filter capa, result = %d", result);
                return result;
            }
        }
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent &reply){

        if (reply.get_cmd() != NL80211_CMD_VENDOR) {
        ALOGE("Ignoring reply with cmd = %d\n", reply.get_cmd());
        return NL_SKIP;
        }

        nlattr *tb = (nlattr*)(reply.get_data(NL80211_ATTR_VENDOR_DATA));
        int len = reply.get_vendor_data_len();
        if(tb == NULL || len == 0){
            ALOGE("ERROR\n");
            return NL_SKIP;
        }

        struct nlattr *tb_vendor[NXP_ATTR_PACKET_FILTER_MAX + 1];
        nla_parse(tb_vendor, NXP_ATTR_PACKET_FILTER_MAX, tb, len, NULL);
        if (!tb_vendor[NXP_ATTR_PACKET_FILTER_VERSION]){
            ALOGE("%s: NXP_ATTR_PACKET_FILTER_VERSION not found", __FUNCTION__);
            return WIFI_ERROR_INVALID_ARGS;
        }
        *mVersion = nla_get_u32(tb_vendor[NXP_ATTR_PACKET_FILTER_VERSION]);
        if (!tb_vendor[NXP_ATTR_PACKET_FILTER_MAX_LEN]) {
            ALOGE("%s: NXP_ATTR_PACKET_FILTER_MAX_LEN not found", __FUNCTION__);
            return WIFI_ERROR_INVALID_ARGS;
        }
        *mMax_len = nla_get_u32(tb_vendor[NXP_ATTR_PACKET_FILTER_MAX_LEN]);
        return NL_OK;
    }
};

class GetValidChannels : public WifiCommand
{
private:
    int Band;
    int maxChannels;
    wifi_channel *Channels;
    int *numChannels;

public:
    GetValidChannels(wifi_interface_handle iface, int band, int max_channels,
                           wifi_channel *channels, int *num_channels)
    : WifiCommand("GetValidChannels", iface, 0)
{
    Band = band;
    maxChannels = max_channels;
    numChannels = num_channels;
    Channels = channels;
    memset(Channels, 0, sizeof(wifi_channel) * maxChannels);
}
    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_GET_VALID_CHANNELS);
        if (ret < 0) {
            ALOGE("Failed to create message to get valid channels - %d", ret);
            return ret;
        }
        nlattr *data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
        ret = mMsg.put_u32(NXP_ATTR_VALID_CHANNELS_BAND, Band);
        if (ret < 0) {
            return ret;
        }
        mMsg.attr_end(data);
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply) {
        if (reply.get_cmd() != NL80211_CMD_VENDOR) {
            ALOGE("Ignoring reply with cmd = %d", reply.get_cmd());
            return NL_SKIP;
        }
        nlattr *vendor_data = (nlattr *)reply.get_data(NL80211_ATTR_VENDOR_DATA);
        int len = reply.get_vendor_data_len();
        if (vendor_data == NULL || len == 0) {
            ALOGE("Error! No data in command response");
            return NL_SKIP;
        }
        struct nlattr *tb_vendor[NXP_ATTR_WIFI_COMMON_MAX + 1];
        nla_parse(tb_vendor, NXP_ATTR_WIFI_COMMON_MAX, vendor_data, len, NULL);
        if(!tb_vendor[NXP_ATTR_VALID_CHANNELS_NUM_CHANNELS]){
            ALOGE("NXP_ATTR_VALID_CHANNELS_NUM_CHANNELS not found");
            return WIFI_ERROR_INVALID_ARGS;
        }
        *numChannels= nla_get_u32(tb_vendor[NXP_ATTR_VALID_CHANNELS_NUM_CHANNELS]);
        if(*numChannels > maxChannels)
            *numChannels = maxChannels;
        if(!tb_vendor[NXP_ATTR_VALID_CHANNEL_LIST]){
            ALOGE("NXP_ATTR_VALID_CHANNEL_LIST not found");
            return WIFI_ERROR_INVALID_ARGS;
        }
        memcpy(Channels, (wifi_channel *)nla_data(tb_vendor[NXP_ATTR_VALID_CHANNEL_LIST]), 
                sizeof(wifi_channel) * (*numChannels));
        return NL_OK;
    }
};

class GetUsableChannels : public WifiCommand
{
private:
    u32 mBandMask;
    u32 mIfaceModeMask;
    u32 mFilterMask;
    u32 mMaxSize;
    u32 *mSize;
    wifi_usable_channel *mChannels;

public:
    GetUsableChannels(wifi_interface_handle handle, u32 band_mask, u32 iface_mode_mask,
            u32 filter_mask, u32 max_size, u32 *size, wifi_usable_channel *channels)
        : WifiCommand("GetUsableChannels", handle, 0)
    {
        mBandMask = band_mask;
        mIfaceModeMask = iface_mode_mask;
        mFilterMask = filter_mask;
        mMaxSize = max_size;
        mSize = size;
        mChannels = channels;
        memset(mChannels, 0, sizeof(wifi_usable_channel) * mMaxSize);
    }

    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_GET_USABLE_CHANNELS);
        if (ret < 0) {
            ALOGE("Failed to create message to get usable channels - %d", ret);
            return ret;
        }
        nlattr *data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
        ret = mMsg.put_u32(NXP_ATTR_USABLE_CHANNEL_BAND, mBandMask);
        if (ret < 0) {
            ALOGE("Failed to put usable channel band mask, ret = %d", ret);
            return ret;
        }
        ret = mMsg.put_u32(NXP_ATTR_USABLE_CHANNEL_IFACE, mIfaceModeMask);
        if (ret < 0) {
            ALOGE("Failed to put usable channel iface mode, ret = %d", ret);
            return ret;
        }
        ret = mMsg.put_u32(NXP_ATTR_USABLE_CHANNEL_FILTER, mFilterMask);
        if (ret < 0) {
            ALOGE("Failed to put usable channel filter, ret = %d", ret);
            return ret;
        }
        ret = mMsg.put_u32(NXP_ATTR_USABLE_CHANNEL_MAX_SIZE, mMaxSize);
        if (ret < 0) {
            ALOGE("Failed to put usable channel max size, ret = %d", ret);
            return ret;
        }
        mMsg.attr_end(data);
        return WIFI_SUCCESS;

    }

    virtual int handleResponse(WifiEvent& reply) {
        if (reply.get_cmd() != NL80211_CMD_VENDOR) {
            ALOGE("Ignoring reply with cmd = %d", reply.get_cmd());
            return NL_SKIP;
        }
        nlattr *vendor_data = (nlattr *)reply.get_data(NL80211_ATTR_VENDOR_DATA);
        int len = reply.get_vendor_data_len();
        if (vendor_data == NULL || len == 0) {
            ALOGE("Error! No data in command response");
            return NL_SKIP;
        }
        struct nlattr *tb_vendor[NXP_ATTR_USABLE_CHANNEL_MAX + 1];
        nla_parse(tb_vendor, NXP_ATTR_USABLE_CHANNEL_MAX, vendor_data, len, NULL);
        if (!tb_vendor[NXP_ATTR_USABLE_CHANNEL_SIZE]) {
            ALOGE("NXP_ATTR_USABLE_CHANNEL_SIZE not found");
            return WIFI_ERROR_INVALID_ARGS;
        }
        *mSize = nla_get_u32(tb_vendor[NXP_ATTR_USABLE_CHANNEL_SIZE]);

	ALOGD("usable channels count: %d", *mSize);
        if (!tb_vendor[NXP_ATTR_USABLE_CHANNEL_LIST]) {
            ALOGE("NXP_ATTR_USABLE_CHANNEL_LIST not found");
            return WIFI_ERROR_INVALID_ARGS;
        }
        memcpy(mChannels, nla_data(tb_vendor[NXP_ATTR_USABLE_CHANNEL_LIST]), sizeof(wifi_usable_channel) * (*mSize));
	hexdump(mChannels, sizeof(wifi_usable_channel) * (*mSize));
        return NL_OK;
    }
};

class GetDriverInterfaceVersion : public WifiCommand
{
public:
    GetDriverInterfaceVersion(wifi_interface_handle handle)
        : WifiCommand("GetDriverInterfaceVersion", handle, 0)
    {
        mInfo = getHalInfo(handle);
    }

    virtual int create() {
        int ret = 0;
        ret = mMsg.create(MARVELL_OUI, NXP_SUBCMD_GET_DRIVER_INTERFACE_VERSION);
        if (ret < 0) {
            ALOGE("Failed to create message to get driver interface version - %d", ret);
            return ret;
        }
        nlattr *data = mMsg.attr_start(NL80211_ATTR_VENDOR_DATA);
        ret = mMsg.put_u8(NXP_ATTR_VHAL_INTERFACE_VERSION, mInfo->hal_interface_version);
        if (ret < 0) {
            ALOGE("Failed to put vhal interface version, ret = %d", ret);
            return ret;
        }
        mMsg.attr_end(data);
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply) {
        if (reply.get_cmd() != NL80211_CMD_VENDOR) {
            ALOGE("Ignoring reply with cmd = %d", reply.get_cmd());
            return NL_SKIP;
        }
        nlattr *vendor_data = (nlattr *)reply.get_data(NL80211_ATTR_VENDOR_DATA);
        int len = reply.get_vendor_data_len();
        if (vendor_data == NULL || len == 0) {
            ALOGE("Error! No data in command response");
            return NL_SKIP;
        }
        struct nlattr *tb_vendor[NXP_ATTR_INTERFACE_VERSION_MAX + 1];
        nla_parse(tb_vendor, NXP_ATTR_INTERFACE_VERSION_MAX, vendor_data, len, NULL);
        if (!tb_vendor[NXP_ATTR_DRIVER_INTERFACE_VERSION]) {
            ALOGE("NXP_ATTR_DRIVER_INTERFACE_VERSION not found");
            return WIFI_ERROR_INVALID_ARGS;
        }
        mInfo->driver_interface_version = nla_get_u8(tb_vendor[NXP_ATTR_DRIVER_INTERFACE_VERSION]);

	ALOGV("Driver interface version: %d", mInfo->driver_interface_version);

        if (mInfo->hal_interface_version != mInfo->driver_interface_version) {
            ALOGW("wifi_hal interface version %d differs from driver interface version %d",
                 mInfo->hal_interface_version, mInfo->driver_interface_version);
	}
        return NL_OK;
    }
};

static int wifi_get_multicast_id(wifi_handle handle, const char *name, const char *group)
{
    GetMulticastIdCommand cmd(handle, name, group);
    int res = cmd.requestResponse();
    if (res < 0)
        return res;
    else
        return cmd.getId();
}

#if defined(NXP_VHAL_PRIV_CMD)
class SendNLVendorCommand : public WifiCommand {
private:
    u32 mLen;
    char* mData;
    u32 mSubcmd;
    u32 mOui;

public:
    SendNLVendorCommand(wifi_interface_handle iface, u32 oui,
                     u32 subcmd,  const u8* data, u32 len)
    : WifiCommand("SendNLVendorCommand", iface, 0)
    {
        mOui = oui;
        mSubcmd = subcmd;
        mData = (char *)data;
        mLen = len;
    }

    virtual int create() {
        int ret = 0;
        ret = mMsg.create(mOui, mSubcmd);
        if(ret < 0){
            ALOGE("Can't create message to send to driver - %d", ret);
            return ret;
        }
        ret = mMsg.put(NL80211_ATTR_VENDOR_DATA, mData, mLen);
        if(ret < 0) {
            ALOGE("Failed to put vendor data");
            return ret;
        }
        return WIFI_SUCCESS;
    }
};

class RecvNLVendorCommand : public WifiCommand {
private:
    u32 mLen;
    u32 mSubcmd;
    u32 mOui;
    wifi_vendor_cmd_callbacks mCallbacks;

public:
    RecvNLVendorCommand(wifi_interface_handle iface, u32 oui,
                     u32 subcmd,  wifi_vendor_cmd_callbacks callbacks)
    : WifiCommand("RecvNLVendorCommand", iface, 0)
    {
        mOui = oui;
        mSubcmd = subcmd;
        mCallbacks = callbacks;
    }

    virtual int create() {
        int ret = 0;
        ret = mMsg.create(mOui, mSubcmd);
        if(ret < 0){
            ALOGE("RecvNLVendorCommand: Can't create message to send to driver - %d", ret);
            return ret;
        }
	uint8_t data = 0; //data for get
        ret = mMsg.put(NL80211_ATTR_VENDOR_DATA, &data, 1);
        if(ret < 0) {
            ALOGE("Failed to put vendor data");
            return ret;
        }
        return WIFI_SUCCESS;
    }

    virtual int handleResponse(WifiEvent& reply) {
       char *buffer = NULL;

       if (reply.get_cmd() != NL80211_CMD_VENDOR) {
            ALOGE("RecvNLVendorCommand: Ignoring reply with cmd = %d", reply.get_cmd());
            return NL_SKIP;
        }

        nlattr *vendor_data = (nlattr *)(reply.get_data(NL80211_ATTR_VENDOR_DATA));
        int len = reply.get_vendor_data_len();
        if (vendor_data == NULL) {
            ALOGE("Error! No data in command response");
            return NL_SKIP;
        }

        uint8_t *data = (uint8_t *)malloc(sizeof(uint8_t) * len);
        if (data == NULL) {
            ALOGE("RecvNLVendorCommand: Error! malloc failed");
            return NL_SKIP;
        }
        memcpy(data, vendor_data, len);

        ALOGV("RecvNLVendorCommand: vendor cmd response:");
        hexdump(data, len);

        if(mCallbacks.on_vendor_cmd_dump) {
            (*mCallbacks.on_vendor_cmd_dump)((char *)data, len);
        }

        if (data)
            free(data);

        return WIFI_SUCCESS;
    }
};
#endif //NXP_VHAL_PRIV_CMD

/////////////////////////////////////////////////////////////////////////

static bool is_wifi_interface(const char *name)
{
    if (strncmp(name, "wlan", 4) != 0 && strncmp(name, "p2p", 3) != 0 &&
          strncmp(name, "mlan", 4) != 0 && strncmp(name, "nan", 3) != 0 &&
	  strncmp(name, "uap", 3) != 0) {
        /* not a wifi interface; ignore it */
        return false;
    } else {
        return true;
    }
}

static int get_interface(const char *name, interface_info *info)
{
    strncpy(info->name, name, INTFCE_NM_SIZE);
    info->id = if_nametoindex(name);
    return WIFI_SUCCESS;
}

wifi_error wifi_init_interfaces(wifi_handle handle)
{
    hal_info *info = (hal_info *)handle;

    struct dirent *de;

    DIR *d = opendir("/sys/class/net");
    if (d == 0)
        return WIFI_ERROR_UNKNOWN;

    int n = 0;
    while ((de = readdir(d))) {
        if (de->d_name[0] == '.')
            continue;
        if (is_wifi_interface(de->d_name) ) {
            n++;
        }
    }

    closedir(d);

    if (n == 0)
        return WIFI_ERROR_NOT_AVAILABLE;

    d = opendir("/sys/class/net");
    if (d == 0)
        return WIFI_ERROR_UNKNOWN;

    info->interfaces = (interface_info **)malloc(sizeof(interface_info *) * n);

    int i = 0;
    while ((de = readdir(d))) {
        if (de->d_name[0] == '.')
            continue;
        if (is_wifi_interface(de->d_name)) {
            interface_info *ifinfo = (interface_info *)malloc(sizeof(interface_info));
            if (get_interface(de->d_name, ifinfo) != WIFI_SUCCESS) {
                free(ifinfo);
                continue;
            }
            ifinfo->handle = handle;
            info->interfaces[i] = ifinfo;
            i++;
        }
    }

    closedir(d);
    ALOGV("Found %d interfaces", n);
    info->num_interfaces = n;
    return WIFI_SUCCESS;
}

wifi_error wifi_get_ifaces(wifi_handle handle, int *num, wifi_interface_handle **interfaces)
{
    hal_info *info = (hal_info *)handle;

    *interfaces = (wifi_interface_handle *)info->interfaces;
    *num = info->num_interfaces;

    return WIFI_SUCCESS;
}

wifi_error wifi_get_iface_name(wifi_interface_handle handle, char *name, size_t size)
{
    interface_info *info = (interface_info *)handle;
    strncpy(name, info->name, (IFNAMSIZ));
    name[IFNAMSIZ - 1] = '\0';
    return WIFI_SUCCESS;
}

wifi_interface_handle wifi_get_wlan_interface(wifi_handle info, wifi_interface_handle *ifaceHandles, int numIfaceHandles)
{
    char buf[IFNAMSIZ];
    wifi_interface_handle wlan0Handle;
    wifi_error res = wifi_get_ifaces((wifi_handle)info, &numIfaceHandles, &ifaceHandles);
    if (res < 0) {
        return NULL;
    }
    for (int i = 0; i < numIfaceHandles; i++) {
        if (wifi_get_iface_name(ifaceHandles[i], buf, sizeof(buf)) == WIFI_SUCCESS) {
            if (strncmp(buf, "wlan0", 5) == 0) {
                ALOGI("found interface %s\n", buf);
                wlan0Handle = ifaceHandles[i];
                return wlan0Handle;
            }
        }
    }
    return NULL;
}

wifi_error wifi_get_supported_feature_set(wifi_interface_handle handle, feature_set *set)
{
    int ret = 0;
    GetSupportedFeatureSet getFeatureSet(handle, set);
    ret = getFeatureSet.requestResponse();
    return (wifi_error)ret;
}

wifi_error wifi_get_concurrency_matrix(wifi_interface_handle handle, int set_size_max,
       feature_set set[], int *set_size)
{
    int ret = 0;
    GetConcurrencyMatrix getConcurrencyMatrix(handle, set_size_max, set, set_size);
    ret = getConcurrencyMatrix.requestResponse();
    return (wifi_error)ret;
}

wifi_error wifi_set_scanning_mac_oui(wifi_interface_handle handle, oui scan_oui)
{
    int ret = 0;
    SetScanningMacOui SetMacOui(handle, scan_oui);
    ret = SetMacOui.requestResponse();
    return (wifi_error) ret;

}

wifi_error wifi_set_nodfs_flag(wifi_interface_handle handle, u32 nodfs)
{
    int ret = 0;
    SetNodfsFlag NodsFlag(handle, nodfs);
    ret = NodsFlag.requestResponse();
    return (wifi_error) ret;
}

wifi_error wifi_configure_nd_offload(wifi_interface_handle iface, u8 enable)
{
    int ret = 0;
    ConfigureNdOffLoad NdOffload(iface, enable);
    ret = NdOffload.requestResponse();
    return (wifi_error) ret;
}

wifi_error wifi_set_country_code(wifi_interface_handle handle, const char *country_code)
{
     if(!handle || !country_code){
        ALOGE("Invalid parameters: handle=%p, country_code=%s", handle, country_code ? country_code : "null");
        return WIFI_ERROR_INVALID_ARGS;
    }
    SetCountryCodeCommand command(handle, country_code);
    return (wifi_error) command.requestResponse();
}

wifi_error wifi_start_rssi_monitoring(wifi_request_id id, wifi_interface_handle
                        iface, s8 max_rssi, s8 min_rssi, wifi_rssi_event_handler eh)
{
    int ret = 0;
    wifi_handle handle = getWifiHandle(iface);
    RSSIMonitorControl *StartRSSI = new RSSIMonitorControl(id, iface, max_rssi, 
                                                           min_rssi, eh);
    wifi_register_cmd(handle, id, StartRSSI);
    ret = StartRSSI->start();
    return (wifi_error)ret;
}


wifi_error wifi_stop_rssi_monitoring(wifi_request_id id, wifi_interface_handle iface)
{
    wifi_handle handle = getWifiHandle(iface);
    wifi_rssi_event_handler handler;
    memset(&handler, 0, sizeof(handler));
    RSSIMonitorControl *StopRSSI = new RSSIMonitorControl(id, iface);
    StopRSSI->cancel_specific(0, 0);
    StopRSSI->releaseRef();
    return WIFI_SUCCESS;
}

wifi_error wifi_set_packet_filter(wifi_interface_handle iface, const u8* program, u32 len)
{
    int ret = 0;
    /* len=0 clears the filters in driver/firmware */
    if(len != 0 && program == NULL){
        ALOGE("No valid program provided");
        return WIFI_ERROR_INVALID_ARGS;
    }
    SetPacketFilterCommand SetFilter (iface, program, len);
    ret = SetFilter.requestResponse();
    return (wifi_error)ret;
}

wifi_error wifi_get_packet_filter_capabilities(wifi_interface_handle handle, u32 *version, u32 *max_len)
{
    int ret = 0;
    if(version == NULL || max_len == NULL) {
        ALOGE("Error! The input version/max_len is NULL");
        return WIFI_ERROR_INVALID_ARGS;
    }
    GetPacketFilterCapaCommand *GetCapa= new GetPacketFilterCapaCommand(handle, version, max_len);
    ret = GetCapa->start();
    return (wifi_error)ret;
}

wifi_error wifi_get_valid_channels(wifi_interface_handle handle,
        int band, int max_channels, wifi_channel *channels, int *num_channels)
{
    int ret = 0;
    if(!max_channels || channels == NULL){
        ALOGE("Error! The input channels is NULL or max_channel is zero");
        return WIFI_ERROR_INVALID_ARGS;
    }
    GetValidChannels ValidChannels(handle, band, max_channels, channels, num_channels);
    ret = ValidChannels.requestResponse();
    return (wifi_error) ret;
}

wifi_error wifi_get_usable_channels(wifi_handle handle, u32 band_mask, u32 iface_mode_mask,
        u32 filter_mask, u32 max_size, u32 *size, wifi_usable_channel *channels)
{
    int numIfaceHandles = 0;
    wifi_interface_handle *ifaceHandles = NULL;
    wifi_interface_handle wlan0Handle;
    int ret = 0;

    ALOGD("wifi_get_usable_channels: band_mask: %d, iface_mode_mask: %d, filter_mask: %d, max_size: %d",
	band_mask, iface_mode_mask, filter_mask, max_size);
    if (!max_size || channels == NULL) {
        ALOGE("Error! max_size is zero or input channels is NULL");
        return WIFI_ERROR_INVALID_ARGS;
    }

    wlan0Handle = wifi_get_wlan_interface((wifi_handle)handle, ifaceHandles, numIfaceHandles);

    GetUsableChannels UsableChannels(wlan0Handle, band_mask, iface_mode_mask, filter_mask, max_size,
        size, channels);
    ret = UsableChannels.requestResponse();
    return (wifi_error) ret;
}

wifi_error wifi_get_driver_interface_version(hal_info *info)
{
    int numIfaceHandles = 0;
    wifi_interface_handle *ifaceHandles = NULL;
    wifi_interface_handle wlan0Handle;
    int ret = 0;

    info->hal_interface_version = WIFI_HAL_INTERFACE_VERSION;
    wlan0Handle = wifi_get_wlan_interface((wifi_handle)info, ifaceHandles, numIfaceHandles);

    GetDriverInterfaceVersion InterfaceVersion(wlan0Handle);
    ret = InterfaceVersion.requestResponse();
    if (ret != WIFI_SUCCESS) {
        ALOGE("Failed to get driver iterface version, ret: %d", ret);
        info->driver_interface_version = 0;
    }
    ALOGI("wifi_get_driver_interface_version: wifi_hal_interface_version: %d, "
       "driver_interface_version: %d", info->hal_interface_version, info->driver_interface_version);
    return (wifi_error)ret;
}

#if defined(NXP_VHAL_PRIV_CMD)
wifi_error wifi_get_ch_load(wifi_interface_handle handle, uint16_t duration,
        wifi_ch_load *ch_stats)
{
    struct android_wifi_priv_cmd *cmd = NULL;
    struct ifreq ifr;
    mlan_ds_ch_load *cl_cfg = NULL;
    struct timespec req, rem;
    char cmd_str[] = "getchload";
    char *iface;
    int ret = WIFI_SUCCESS;
    int sockfd;
    u8 *buffer = NULL;
    u8 repeat = 0;
    int8_t status = WIFI_SUCCESS;

    iface = ((interface_info *)handle)->name;
    ALOGI("getchload for iface: %s, duration: %d", iface, duration);

    /*
     * Create a socket
     */
    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        ALOGE("getchload: failed to create socket");
        return WIFI_ERROR_UNKNOWN;
    }

    strncpy(intf_name, iface, IFNAMSIZ-1);

    /* Initialize buffer */
    buffer = (u8 *) malloc(BUFFER_LENGTH);
    if (!buffer) {
        ALOGE("getchload: ERR:Cannot allocate buffer for command!");
        return WIFI_ERROR_UNKNOWN;
    }

    memset(buffer, 0, BUFFER_LENGTH);
    prepare_buffer(buffer, cmd_str, 0, NULL);
    cl_cfg = (mlan_ds_ch_load*)(buffer + strlen(CMD_NXP) + strlen(cmd_str));
    memset(cl_cfg, 0, sizeof(mlan_ds_ch_load));
    cl_cfg->action = ACTION_GET;

    if (duration > MAX_CH_LOAD_DURATION || duration < 1) {
        cl_cfg->duration = MAX_CH_LOAD_DURATION;
    } else {
        cl_cfg->duration = duration;
    }

    ALOGD("getchload: action=%d duration: %d\n",cl_cfg->action, cl_cfg->duration);

    /* Send command */
    cmd = (struct android_wifi_priv_cmd *) malloc(sizeof(struct android_wifi_priv_cmd));
    if (!cmd) {
        ALOGE("getchload: ERR:Cannot allocate buffer for priv command!");
        ret = WIFI_ERROR_UNKNOWN;
        goto done;
    }

    /* Fill up buffer */
    memset(cmd, 0, sizeof(struct android_wifi_priv_cmd));
    memcpy(&cmd->buf, &buffer, sizeof(buffer));
    cmd->used_len = 0;
    cmd->total_len = BUFFER_LENGTH;

    /* Perform IOCTL */
    memset(&ifr, 0, sizeof(struct ifreq));
    strncpy(ifr.ifr_ifrn.ifrn_name, intf_name, strlen(intf_name));
    ifr.ifr_ifru.ifru_data = (void *) cmd;
    if (ioctl(sockfd, MLAN_ETH_PRIV, &ifr)) {
        ALOGE("getchload: ioctl failed");
        ret = WIFI_ERROR_UNKNOWN;
        goto done;
    }

    ALOGV("getchload: ioctl success");
    do {
        memset(&req, 0, sizeof(req));
        memset(&rem, 0, sizeof(rem));
	status = 0;
        if (repeat == 0) { /* For the first iteration */
            req.tv_nsec = cl_cfg->duration * 10 * (long)(1000000); /* converting to ms and then to ns */
        } else { /* rest iteration to poll */
            req.tv_nsec = (long)(100000); /* 100us */
        }
        nanosleep(&req, &rem);
        repeat = 1;
        status = process_ch_load_results(sockfd, ch_stats);
     } while (status == -EAGAIN);

done:
    if (cmd)
        free(cmd);
    if (buffer)
        free(buffer);
    close(sockfd);
    return (wifi_error)ret;
}

static int process_ch_load_results(int sockfd, wifi_ch_load *ch_stats)
{
    struct android_wifi_priv_cmd *cmd = NULL;
    struct ifreq ifr;
    mlan_ds_ch_load *cl_cfg = NULL;
    char cmd_str[] = "getloadresults";
    int ret = WIFI_SUCCESS;
    u8 *buffer = NULL;

    /* Initialize buffer */
    buffer = (u8 *) malloc(BUFFER_LENGTH);
    if (!buffer) {
        ALOGE("process_ch_load_results: ERR:Cannot allocate buffer for command!");
        return WIFI_ERROR_UNKNOWN;
    }

    memset(buffer, 0, BUFFER_LENGTH);
    prepare_buffer(buffer, cmd_str, 0, NULL);
    cl_cfg = (mlan_ds_ch_load*)(buffer + strlen(CMD_NXP) + strlen(cmd_str));
    memset(cl_cfg, 0, sizeof(mlan_ds_ch_load));
    cl_cfg->action = ACTION_GET;

    /* Send command */
    cmd = (struct android_wifi_priv_cmd *) malloc(sizeof(struct android_wifi_priv_cmd));
    if (!cmd) {
        ALOGE("process_ch_load_results: ERR:Cannot allocate buffer for priv command!");
        ret = WIFI_ERROR_UNKNOWN;
        goto done;
    }

    /* Fill up buffer */
    memset(cmd, 0, sizeof(struct android_wifi_priv_cmd));
    memcpy(&cmd->buf, &buffer, sizeof(buffer));
    cmd->used_len = 0;
    cmd->total_len = BUFFER_LENGTH;

    /* Perform IOCTL */
    memset(&ifr, 0, sizeof(struct ifreq));
    strncpy(ifr.ifr_ifrn.ifrn_name, intf_name, strlen(intf_name));
    ifr.ifr_ifru.ifru_data = (void *) cmd;

    if (ioctl(sockfd, MLAN_ETH_PRIV, &ifr)) {
        if (errno == EAGAIN) {
            ret = -EAGAIN;
        } else {
            ALOGE("process_ch_load_result: getloadresults ioctl failed");
            ret = WIFI_ERROR_UNKNOWN;
        }
        if (cmd)
            free(cmd);
        if (buffer)
            free(buffer);
        return ret;
    }
    ALOGI("getchload: process_ch_load_result: Channel Info: ch_load=%d, noise=%d rx_quality=%d",
	  cl_cfg->ch_load_param, cl_cfg->noise, cl_cfg->rx_quality);
    ch_stats->ch_load = cl_cfg->ch_load_param;
    ch_stats->noise = cl_cfg->noise;
    ch_stats->rx_quality = cl_cfg->rx_quality;

 done:
    if (cmd)
        free(cmd);
    if (buffer)
        free(buffer);

    return ret;
}

wifi_error wifi_set_wacp_mode(wifi_interface_handle handle, uint8_t mode)
{
    apcmdbuf_sys_configure *cmd_buf = NULL;
    tlvbuf_wacp_mode *tlv = NULL;
    u8 *buffer = NULL;
    char *iface;
    u16 cmd_len = 0;
    u16 buf_len = BUFFER_LENGTH;
    int ret = WIFI_SUCCESS;

    iface = ((interface_info *)handle)->name;
    ALOGI("set wacp_mode for iface: %s to : %d", iface, mode);
    strncpy(uap_intf_name, iface, IFNAMSIZ-1);

    /* Initialize the command length */
    cmd_len = sizeof(apcmdbuf_sys_configure) + sizeof(tlvbuf_wacp_mode);

    /* Initialize the command buffer */
    buffer = (u8 *) malloc(buf_len);
    if (!buffer) {
        ALOGE("wifi_set_wacp_mode: ERR:Cannot allocate buffer for command!\n");
        return WIFI_ERROR_UNKNOWN;
    }
    memset(buffer, 0, buf_len);

    /* Locate headers */
    cmd_buf = (apcmdbuf_sys_configure *) buffer;
    tlv = (tlvbuf_wacp_mode*) (buffer + sizeof(apcmdbuf_sys_configure));

    /* Fill the command buffer */
    cmd_buf->cmd_code = APCMD_SYS_CONFIGURE;
    cmd_buf->size = cmd_len;
    cmd_buf->seq_num = 0;
    cmd_buf->result = 0;
    tlv->tag = MRVL_AP_WACP_MODE_TLV_ID;
    tlv->length = 1;
    cmd_buf->action = ACTION_SET;
    tlv->wacp_mode = mode;

    /* Send the command */
    ret = uap_ioctl((u8 *) cmd_buf, &cmd_len, buf_len);

    /* Process response */
    if (ret == UAP_SUCCESS) {
        /* Verify response */
        if ((cmd_buf->cmd_code != (APCMD_SYS_CONFIGURE | APCMD_RESP_CHECK)) ||
            (tlv->tag != MRVL_AP_WACP_MODE_TLV_ID)) {
            ALOGE("wifi_set_wacp_mode: ERR:Corrupted response! cmd_code=%x, Tlv->tag=%x",
                   cmd_buf->cmd_code, tlv->tag);
            free(buffer);
            return WIFI_ERROR_UNKNOWN;
        }

       /* Print response */
        if (cmd_buf->result == CMD_SUCCESS) {
            ALOGI("wifi_set_wacp_mode: WACP Mode setting successful");
            ret = WIFI_SUCCESS;
        } else {
            ALOGE("wifi_set_wacp_mode: ERR:Could not set WACP Mode !");
            ret = WIFI_ERROR_UNKNOWN;
        }
    } else {
        ALOGE("wifi_set_wacp_mode: ERR:Command sending failed!");
        ret = WIFI_ERROR_UNKNOWN;
    }

    if (buffer)
        free(buffer);
    return (wifi_error)ret;
}

wifi_error wifi_get_wacp_mode(wifi_interface_handle handle, uint8_t *mode)
{
    apcmdbuf_sys_configure *cmd_buf = NULL;
    tlvbuf_wacp_mode *tlv = NULL;
    u8 *buffer = NULL;
    char *iface;
    u16 cmd_len = 0;
    u16 buf_len = BUFFER_LENGTH;
    int ret = WIFI_SUCCESS;

    iface = ((interface_info *)handle)->name;
    ALOGI("get wacp_mode for iface: %s", iface);
    strncpy(uap_intf_name, iface, IFNAMSIZ-1);

    /* Initialize the command length */
    cmd_len = sizeof(apcmdbuf_sys_configure) + sizeof(tlvbuf_wacp_mode);

    /* Initialize the command buffer */
    buffer = (u8 *) malloc(buf_len);
    if (!buffer) {
        ALOGE("wifi_get_wacp_mode: ERR:Cannot allocate buffer for command!\n");
        return WIFI_ERROR_UNKNOWN;
    }
    memset(buffer, 0, buf_len);

    /* Locate headers */
    cmd_buf = (apcmdbuf_sys_configure *) buffer;
    tlv = (tlvbuf_wacp_mode*) (buffer + sizeof(apcmdbuf_sys_configure));

    /* Fill the command buffer */
    cmd_buf->cmd_code = APCMD_SYS_CONFIGURE;
    cmd_buf->size = cmd_len;
    cmd_buf->seq_num = 0;
    cmd_buf->result = 0;
    tlv->tag = MRVL_AP_WACP_MODE_TLV_ID;
    tlv->length = 1;
    cmd_buf->action = ACTION_GET;

    /* Send the command */
    ret = uap_ioctl((u8 *) cmd_buf, &cmd_len, buf_len);

    /* Process response */
    if (ret == UAP_SUCCESS) {
        /* Verify response */
        if ((cmd_buf->cmd_code != (APCMD_SYS_CONFIGURE | APCMD_RESP_CHECK)) ||
            (tlv->tag != MRVL_AP_WACP_MODE_TLV_ID)) {
            ALOGE("wifi_get_wacp_mode: ERR:Corrupted response! cmd_code=%x, Tlv->tag=%x",
                   cmd_buf->cmd_code, tlv->tag);
            free(buffer);
            return WIFI_ERROR_UNKNOWN;
        }

       /* Print response */
        if (cmd_buf->result == CMD_SUCCESS) {
            ALOGI("wifi_get_wacp_mode: WACP Mode %s(0x%x)",
                   (tlv->wacp_mode) ? "Enabled" : "Disabled", tlv->wacp_mode);
            *mode = tlv->wacp_mode;
            ret = WIFI_SUCCESS;
        } else {
            ALOGE("wifi_get_wacp_mode: ERR:Could not get WACP Mode !");
            ret = WIFI_ERROR_UNKNOWN;
        }
    } else {
        ALOGE("wifi_get_wacp_mode: ERR:Command sending failed!");
        ret = WIFI_ERROR_UNKNOWN;
    }

    if (buffer)
        free(buffer);
    return (wifi_error)ret;
}

/**
 *  @brief Performs the uap ioctl operation to send the command to
 *  the driver.
 *
 *  @param cmd           Pointer to the command buffer
 *  @param size          Pointer to the command size. This value is
 *                       overwritten by the function with the size of the
 *                       received response.
 *  @param buf_size      Size of the allocated command buffer
 *  @return              UAP_SUCCESS or UAP_FAILURE
 */
static int uap_ioctl(u8 * cmd, u16 * size, u16 buf_size)
{
    struct ifreq ifr;
    apcmdbuf *header = NULL;
    int sockfd;
    mrvl_priv_cmd * mrvl_cmd = NULL;
    u8 *buf = NULL, *temp = NULL;
    u16 mrvl_header_len = 0;
    int ret = UAP_SUCCESS;

    if (buf_size < *size) {
        ALOGE("uap_ioctl: buf_size should not less than cmd buffer size\n");
        return UAP_FAILURE;
    }

    /* Open socket */
    if ((sockfd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        printf("ERR:Cannot open socket\n");
        return UAP_FAILURE;
    }
    *(u32 *) cmd = buf_size - BUF_HEADER_SIZE;

    mrvl_header_len = strlen(CMD_NXP) + strlen(PRIV_CMD_HOSTCMD);
    buf = (unsigned char *) malloc(buf_size + sizeof(mrvl_priv_cmd) + mrvl_header_len);
    if (buf == NULL){
         close(sockfd);
         return UAP_FAILURE;
    }

    memset(buf, 0, buf_size + sizeof(mrvl_priv_cmd) + mrvl_header_len);
    /* Fill up buffer */
    mrvl_cmd = (mrvl_priv_cmd *)buf;
    mrvl_cmd->buf = buf + sizeof(mrvl_priv_cmd);
    mrvl_cmd->used_len = 0;
    mrvl_cmd->total_len = buf_size + mrvl_header_len;
    /* Copy NXP command string */
    temp = mrvl_cmd->buf;
    memcpy((char *)temp, CMD_NXP, strlen(CMD_NXP));
    temp += (strlen(CMD_NXP));
    /* Insert command string*/
    memcpy((char *)temp, PRIV_CMD_HOSTCMD, strlen(PRIV_CMD_HOSTCMD));
    temp += (strlen(PRIV_CMD_HOSTCMD));

    memcpy(temp, (u8 *)cmd, *size);

    /* Initialize the ifr structure */
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_ifrn.ifrn_name, uap_intf_name, IFNAMSIZ -1);
    ifr.ifr_ifru.ifru_data = (void *) mrvl_cmd;
    header = (apcmdbuf *) (buf + sizeof(mrvl_priv_cmd) + mrvl_header_len);
    header->size = *size - BUF_HEADER_SIZE;
    if (header->cmd_code == APCMD_SYS_CONFIGURE) {
        apcmdbuf_sys_configure *sys_cfg;
        sys_cfg = (apcmdbuf_sys_configure *) header;
        sys_cfg->action = sys_cfg->action;
    }

    /* Perform ioctl */
    if (ioctl(sockfd, MLAN_ETH_PRIV, &ifr)) {
        ALOGE("uap_ioctl: ioctl failed for interface: %s", uap_intf_name);
        ret = UAP_FAILURE;
        goto done;
    }
    header->cmd_code &= HostCmd_CMD_ID_MASK;
    header->cmd_code |= APCMD_RESP_CHECK;
    *size = header->size;

    /* Validate response size */
    if (*size > (buf_size - BUF_HEADER_SIZE)) {
        ALOGE("uap_ioctl: ERR:Response size (%d) greater than buffer size (%d)! Aborting!\n",
             *size, buf_size);
        ret = UAP_FAILURE;
        goto done;
    }
    memcpy(cmd, (u8 *)header, *size + BUF_HEADER_SIZE);

done:
    /* Close socket */
    close(sockfd);
    if (buf)
        free(buf);
    return ret;

}

/**
 * @brief nable/Disable edmac
 *
 * @param enable     0 - disable, 1 - enable
 * @return           WIFI_SUCCESS or WIFI_ERROR_UNKNOWN
 */
wifi_error wifi_set_edmac_enabled(wifi_interface_handle handle, uint8_t enable)
{
    char *iface;
    FILE *fd;
    int sockfd;
    u8 *buffer = NULL;
    HostCmd_DS_GEN *hostcmd;
    u8 *hostcmd_data;
    mrvl_priv_cmd *cmd = NULL;
    struct ifreq ifr;
    wifi_error ret = WIFI_SUCCESS;

    iface = ((interface_info *)handle)->name;
    ALOGI("%s: set edmac state for iface: %s to : %s", __FUNCTION__, iface, enable? "enable": "disable");

    /* Open socket */
    if ((sockfd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        ALOGE("%s: Failed to open socket", __FUNCTION__);
        return WIFI_ERROR_UNKNOWN;
    }

    fd = fopen(EDMAC_CONFIG, "r");
    if (fd == NULL) {
        ALOGE("%s: Failed to open config file: %s", __FUNCTION__, EDMAC_CONFIG);
        ret = WIFI_ERROR_UNKNOWN;
        goto done;
    }

    /* Initialize the command buffer */
    buffer = (u8 *) malloc(BUFFER_LENGTH);
    if (!buffer) {
        ALOGE("%s: Failed to allocate buffer for command", __FUNCTION__);
        ret = WIFI_ERROR_UNKNOWN;
        goto done;
    }
    memset(buffer, 0, BUFFER_LENGTH);

    /* Prepare hostcmd buffer */
    prepare_buffer(buffer, (char *)PRIV_CMD_HOSTCMD, 0, NULL);

    if (WIFI_SUCCESS != prepare_host_cmd_buffer(fd, (char *)EDMAC_CMDNAME,
				buffer + strlen(CMD_NXP) + strlen(PRIV_CMD_HOSTCMD))) {
        ALOGE("%s: Failed to prepare host_cmd  buffer", __FUNCTION__);
        ret = WIFI_ERROR_UNKNOWN;
        goto done;
    }

    hostcmd = (HostCmd_DS_GEN*)(buffer + strlen(CMD_NXP) + strlen(PRIV_CMD_HOSTCMD) + sizeof(u32));
    hostcmd_data = (u8 *)hostcmd + S_DS_GEN;

    //update enable/disable param:
    if (enable) {
        hostcmd_data[0] = 1;
        hostcmd_data[4] = 1;
    } else {
        hostcmd_data[0] = 0;
        hostcmd_data[4] = 0;
    }

    ALOGV("%s: hostcmd_data: ", __FUNCTION__);
    hexdump((void *)hostcmd_data, (hostcmd->size - S_DS_GEN));

    cmd = (mrvl_priv_cmd *) malloc(sizeof(mrvl_priv_cmd));
    if (!cmd) {
        ALOGE("%s: Failed to allocate memory for mrvl_priv_cmd", __FUNCTION__);
        ret = WIFI_ERROR_UNKNOWN;
	goto done;
    }

    cmd->buf = buffer;
    cmd->used_len = 0;
    cmd->total_len = BUFFER_LENGTH;

    /* Perform ioctl */
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_ifrn.ifrn_name, iface, IFNAMSIZ -1);
    ifr.ifr_ifru.ifru_data = (void *) cmd;

    if (ioctl(sockfd, MLAN_ETH_PRIV, &ifr)) {
        ALOGE("%s: ioctl failed for interface: %s", __FUNCTION__, iface);
        ret = WIFI_ERROR_UNKNOWN;
        goto done;
    }

    /* Process result */
    process_host_cmd_resp((char *)PRIV_CMD_HOSTCMD, buffer);

done:
    close(sockfd);
    if (fd)
        fclose(fd);
    if (buffer)
        free(buffer);
    if (cmd)
        free(cmd);

    return ret;
}

wifi_error wifi_vendor_cmd_send(wifi_interface_handle handle, u32 oui, u32 subcmd, const u8* hex_data, u32 len)
{
    char *iface;
    int ret = WIFI_SUCCESS;
    u8 *data = NULL;
    int res;

    iface = ((interface_info *)handle)->name;
    ALOGI("%s: NL vendor_cmd_send on iface: %s, oui: %x, subcmd: %x len: %d", __func__, iface, oui, subcmd, len);

    ALOGD("hex command buffer data: %s", hex_data);

    if (!strncasecmp("0x", (char *)hex_data, 2)) {
        hex_data += 2;
    }

    ALOGV("hex command buffer data: %s", hex_data);
    hexdump((void *)hex_data, len);

    //convert hex_data to binary data
    if (len) {
        len /= 2;
        data = (uint8_t *)malloc(len);
        if (!data) {
            ALOGE("wifi_set_vendor_cmd: malloc failed");
            return WIFI_ERROR_UNKNOWN;
        }

        hexs2bin(hex_data, data, len);
    }

    ALOGV("wifi_vendor_cmd_send: vendor data hexdump after binary conversion: len: %d, hexdump:", len);
    hexdump((void *)data, len);

    SendNLVendorCommand SendVendorCmd(handle, oui, subcmd, data, len);
    ret = SendVendorCmd.requestResponse();

    if (data)
        free(data);

    return (wifi_error)ret;
}

wifi_error wifi_vendor_cmd_recv(wifi_interface_handle handle, u32 oui, u32 subcmd, wifi_vendor_cmd_callbacks callbacks)
{
    char *iface;
    int ret = WIFI_SUCCESS;
    u8 *data = NULL;
    int res;

    iface = ((interface_info *)handle)->name;
    ALOGI("%s:NL vendor_cmd_recv on iface: %s, oui: %x, subcmd: %x", __func__, iface, oui, subcmd);

    RecvNLVendorCommand RecvVendorCmd(handle, oui, subcmd, callbacks);
    ret = RecvVendorCmd.requestResponse();

    return (wifi_error)ret;
}
#endif //NXP_VHAL_PRIV_CMD

/////////////////////////////////////////////////////////////////////////////
