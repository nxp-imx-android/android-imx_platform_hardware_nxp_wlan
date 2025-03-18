// Copyright 2025 NXP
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

package libwifi

import (
    "android/soong/android"
    "android/soong/cc"
    "strings"
    "strconv"
)

func init() {
    android.RegisterModuleType("lib_driver_cmd_nxp_default", libDriverCmdFactory)
}

func libDriverCmdFactory() android.Module {
    module := cc.DefaultsFactory()
    android.AddLoadHook(module, libDriverCmdLoadHook)
    return module
}

func libDriverCmdLoadHook(ctx android.LoadHookContext) {
    type props struct {
        Target struct {
            Android struct {
                Cflags       []string
                Include_dirs []string
            }
            Android64 struct {
                Cflags []string
            }
        }
        Cflags       []string
        Include_dirs []string
    }

    p := &props{}
    var version int = ctx.AConfig().PlatformSdkVersion().FinalOrFutureInt()
    p.Cflags = append(p.Cflags, "-DPLATFORM_SDK_VERSION="+strconv.Itoa(version))

    if version  >= 31 {
        p.Cflags = append(p.Cflags, "-DANDROID_12_PLUS")
    }

    driver := ctx.Config().VendorConfig("IMXPLUGIN").String("BOARD_WPA_SUPPLICANT_DRIVER")
    switch driver {
    case "NL80211":
        p.Include_dirs = append(p.Include_dirs,
            "external/libnl/include",
            "external/libnl-headers",
        )
    case "WEXT":
        p.Cflags = append(p.Cflags, "-DCONFIG_DRIVER_WEXT")
    }

    targetArch := ctx.Config().Targets[android.Android][0].Arch.ArchType.Name
     if strings.Contains(targetArch, "64") {
             p.Cflags = append(p.Cflags, "-DMLAN_64BIT")
         }
    p.Target.Android.Cflags = p.Cflags
    ctx.AppendProperties(p)
}
