set_project("BedrockInjector")
set_version("2.0.0-dev")
set_languages("cxx20")

add_rules("mode.release", "mode.debug")
set_runtimes("MD")
if is_host("linux") then
    toolchain("xwin-clang-cl")
        set_kind("standalone")
        set_toolset("cc", "clang-cl")
        set_toolset("cxx", "clang-cl")
        set_toolset("ld", "lld-link")
        set_toolset("sh", "lld-link")
        set_toolset("ar", "llvm-lib")
        on_check(function (toolchain)
            import("lib.detect.find_program")
            local xwin = os.getenv("XWIN_DIR") or path.join(os.getenv("HOME"), ".xwin")
            return os.isdir(path.join(xwin, "crt"))
                and find_program("clang-cl") ~= nil
                and find_program("lld-link") ~= nil
        end)
        on_load(function (toolchain)
            local xwin = os.getenv("XWIN_DIR") or path.join(os.getenv("HOME"), ".xwin")
            local cflags = {
                "--target=x86_64-pc-windows-msvc",
                "-Wno-msvc-not-found",
                "-imsvc" .. path.join(xwin, "crt", "include"),
                "-imsvc" .. path.join(xwin, "sdk", "include", "ucrt"),
                "-imsvc" .. path.join(xwin, "sdk", "include", "um"),
                "-imsvc" .. path.join(xwin, "sdk", "include", "shared"),
                "-imsvc" .. path.join(xwin, "sdk", "include", "winrt"),
            }
            local ldflags = {
                "/MACHINE:X64",
                "/LIBPATH:" .. path.join(xwin, "crt", "lib", "x64"),
                "/LIBPATH:" .. path.join(xwin, "sdk", "lib", "ucrt", "x64"),
                "/LIBPATH:" .. path.join(xwin, "sdk", "lib", "um", "x64"),
            }
            toolchain:add("cxflags", cflags)
            toolchain:add("ldflags", ldflags)
            toolchain:add("shflags", ldflags)
        end)
    toolchain_end()
end

-- Shared CLI multi-mod injector (zero external runtime DLLs)
target("BedrockInjector")
    set_kind("binary")
    set_toolchains(is_host("linux") and "xwin-clang-cl" or "clang-cl")
    set_symbols("debug")
    add_files("src/BedrockInjector.cpp")
    add_includedirs("src")
    add_cxxflags("/EHa", "/utf-8", "-W4", "-Wno-unused-parameter", "-Wno-missing-field-initializers", {force = true})
    add_defines("UNICODE", "_UNICODE", "NOMINMAX", "WIN32_LEAN_AND_MEAN")
    add_syslinks("user32", "ole32", "shell32", "advapi32", "shlwapi")

-- Native Win32 GUI launcher + --silent mode (zero external runtime DLLs)
target("BedrockLauncher")
    set_kind("binary")
    set_toolchains(is_host("linux") and "xwin-clang-cl" or "clang-cl")
    set_symbols("debug")
    add_files("src/BedrockLauncher.cpp")
    add_includedirs("src")
    add_cxxflags("/EHa", "/utf-8", "-W4", "-Wno-unused-parameter", "-Wno-missing-field-initializers", {force = true})
    add_defines("UNICODE", "_UNICODE", "NOMINMAX", "WIN32_LEAN_AND_MEAN")
    add_ldflags("/SUBSYSTEM:WINDOWS", {force = true})
    add_syslinks("user32", "gdi32", "comctl32", "shell32", "ole32", "advapi32", "shlwapi", "winhttp", "bcrypt", "dxgi")

-- Priority-5 in-process shared host runtime (BedrockHostApiV1/V2 + verified all-dim WorldGenerator/LevelData + BlockVisualRegistry)
target("BedrockInjectorDll")
    set_kind("shared")
    set_basename("BedrockInjector")
    set_toolchains(is_host("linux") and "xwin-clang-cl" or "clang-cl")
    set_symbols("debug")
    add_files(
        "src/host/HostRuntime.cpp",
        "src/host/BlockVisualRegistry.cpp",
        "src/host/HostStageSuppressor.cpp",
        "third_party/minhook/src/buffer.c",
        "third_party/minhook/src/hook.c",
        "third_party/minhook/src/trampoline.c",
        "third_party/minhook/src/hde/hde64.c"
    )
    add_includedirs("src", "src/host", "third_party/minhook/include")
    add_cxxflags("/EHa", "/utf-8", "-W4", "-Wno-unused-parameter", "-Wno-missing-field-initializers", {force = true})
    add_cflags("/utf-8", "-Wno-unused-parameter", {force = true})
    add_shflags("/PDB:build/windows/x64/release/BedrockInjector.dll.pdb", {force = true})
    add_defines("UNICODE", "_UNICODE", "NOMINMAX", "WIN32_LEAN_AND_MEAN")
    add_syslinks("user32", "advapi32", "ole32", "windowscodecs")

-- Optional WineGDK / BedrockOnLinux (Steam Deck) version.dll proxy loader
target("BedrockProxyVersion")
    set_kind("shared")
    set_basename("version")
    set_toolchains(is_host("linux") and "xwin-clang-cl" or "clang-cl")
    set_symbols("debug")
    add_files("src/proxy/ProxyLoader.cpp")
    add_includedirs("src")
    add_cxxflags("/EHa", "/utf-8", "-W4", "-Wno-unused-parameter", "-Wno-missing-field-initializers", {force = true})
    add_shflags("/PDB:build/windows/x64/release/version_proxy.pdb", {force = true})
    add_defines("UNICODE", "_UNICODE", "NOMINMAX", "WIN32_LEAN_AND_MEAN")
    add_syslinks("kernel32", "user32")
