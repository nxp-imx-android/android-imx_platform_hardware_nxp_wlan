// Copyright 2024 NXP
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.


package wifi_hal

import (
    "android/soong/android"
    "android/soong/cc"
    "strings"
    "github.com/google/blueprint/proptools"
    "strconv"
)

func init() {
    android.RegisterModuleType("nxp_wifi_cc_defaults",libwifiHalADefaultsFactory)
}

func libwifiHalADefaultsFactory() android.Module {
    module := cc.DefaultsFactory()
    android.AddLoadHook(module, libwifiHalADefaults)
    return module
}

func libwifiHalADefaults(ctx android.LoadHookContext) {
    var Cflags []string
    var Cppflags []string
    type props struct {
        Target struct {
            Android struct {
                Cppflags    []string
                Cflags      []string
                proprietary *bool
                Include_dirs []string
                Header_libs []string
            }
        }
    }
    p := &props{}
    var platformVersion string = ctx.AConfig().PlatformVersionName()
    switch platformVersion {
    case "9":
        Cflags = append(Cflags, "-DANDROID_9")
    case "8":
        Cflags = append(Cflags, "-DANDROID_8")
    case "7":
        Cflags = append(Cflags, "-DANDROID_7")
    case "6":
        Cflags = append(Cflags, "-DANDROID_6")
    }

    vendorConfig := ctx.Config().VendorConfig("IMXPLUGIN")

    if vendorConfig.Bool("NXP_WIFI_HAL_PRIV_CMD") {
        Cppflags = append(Cppflags, "-DNXP_VHAL_PRIV_CMD")
    }

    if vendorConfig.Bool("NXP_WIFI_POST_RECOVERY_SCRIPT") {
        Cppflags = append(Cppflags, "-DNXP_POST_RECOVERY_SCRIPT")
    }

    targetArch := ctx.Config().Targets[android.Android][0].Arch.ArchType.Name
    if strings.Contains(targetArch, "64") {
        Cflags = append(Cflags, "-DMLAN_64BIT")
    }

    //Handling version-specific configurations to handle legacy header dependencies
    //and libnl references
    var version int = ctx.AConfig().PlatformSdkVersion().FinalOrFutureInt()
    //Converting Version to string before concat
    Cflags = append(Cflags, "-DPLATFORM_SDK_VERSION="+strconv.Itoa(version))
    //33:android13, 34:android14, 35:android-15
    if(version >= 35) {
        p.Target.Android.Include_dirs = append(p.Target.Android.Include_dirs, "external/libnl/lib/")
        p.Target.Android.Header_libs = append(p.Target.Android.Header_libs, "wifi_legacy_headers")
    }

    //Enable CSI support, uncomment below for RTT support
    //Cflags = append(Cflags, "-DCSI_SUPPORT")

    p.Target.Android.Cflags = Cflags
    p.Target.Android.Cppflags = Cppflags
    p.Target.Android.proprietary = proptools.BoolPtr(true)
    ctx.AppendProperties(p)
}
