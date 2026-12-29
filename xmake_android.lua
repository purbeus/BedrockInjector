-- BedrockInjector Android ARM64 NDK + Linux (mcpelauncher) Build Definition
-- Produces: libbedrockinjector.so (ARM64 Dobby/ShadowHook + ELF /proc/self/maps resolver + LD_PRELOAD / Zygisk seam)
-- Usage:
--   Android ARM64: xmake f -f xmake_android.lua -p android -a arm64-v8a --ndk=$ANDROID_NDK_HOME -m release && xmake -f xmake_android.lua
--   Linux native:  xmake f -f xmake_android.lua -p linux -a x86_64 -m release && xmake -f xmake_android.lua

set_project("BedrockInjector-Android")
set_version("2.0.0")
add_rules("mode.debug", "mode.release")

option("hook_backend")
    set_default("auto")
    set_showmenu(true)
    set_values("auto", "dobby", "shadowhook", "none")
    set_description("Optional static/shared ARM64 inline hook library (auto uses dynamic dlopen/dlsym)")
option_end()

option("dobby_dir")
    set_default("")
    set_showmenu(true)
    set_description("Optional path to prebuilt Dobby prefix (include/ and lib/)")
option_end()

option("shadowhook_dir")
    set_default("")
    set_showmenu(true)
    set_description("Optional path to prebuilt ShadowHook prefix (include/ and lib/)")
option_end()

target("bedrockinjector")
    set_kind("shared")
    set_basename("bedrockinjector") -- emits libbedrockinjector.so
    set_languages("c++20")
    set_symbols("debug")

    add_defines("BEDROCKINJECTOR_POSIX_HOST=1")

    if is_plat("android") then
        add_defines("BEDROCKINJECTOR_ANDROID_ARM64=1")
        add_syslinks("log", "android", "dl")
        add_cxflags("-fPIC", "-fvisibility=hidden", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-missing-field-initializers", {force = true})
        add_shflags("-Wl,--gc-sections", "-Wl,-z,max-page-size=16384", {force = true})
    elseif is_plat("linux") then
        add_defines("BEDROCKINJECTOR_LINUX_MCPELAUNCHER=1")
        add_syslinks("dl", "pthread")
        add_cxflags("-fPIC", "-fvisibility=hidden", "-Wall", "-Wextra", "-Wno-unused-parameter", "-Wno-missing-field-initializers", {force = true})
        add_shflags("-Wl,--gc-sections", {force = true})
    end

    if is_mode("release") then
        set_optimize("fastest")
    end

    local backend = get_config("hook_backend") or "auto"
    if backend == "dobby" then
        add_defines("BEDROCKINJECTOR_HAS_DOBBY=1")
        local ddir = get_config("dobby_dir")
        if ddir and #ddir > 0 then
            add_includedirs(path.join(ddir, "include"))
            add_linkdirs(path.join(ddir, "lib"))
            add_links("dobby")
        end
    elseif backend == "shadowhook" then
        add_defines("BEDROCKINJECTOR_HAS_SHADOWHOOK=1")
        local sdir = get_config("shadowhook_dir")
        if sdir and #sdir > 0 then
            add_includedirs(path.join(sdir, "include"))
            add_linkdirs(path.join(sdir, "lib"))
            add_links("shadowhook")
        end
    end

    add_includedirs("src", "src/host")
    add_files(
        "src/platform/AndroidArm64Hooks.cpp"
    )
target_end()
