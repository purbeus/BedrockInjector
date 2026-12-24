add_rules("mode.debug", "mode.release")

if not has_config("vs_runtime") then
    set_runtimes("MD")
end

target("BedrockInjector")
    set_kind("binary")
    set_languages("c++20")
    set_symbols("debug")
    if is_plat("windows") then
        add_defines("NOMINMAX", "UNICODE", "_UNICODE")
        add_cxflags("/utf-8", "/W4")
        set_toolchains("clang-cl")
        add_syslinks("kernel32", "advapi32", "user32", "shell32", "ole32")
    end
    add_includedirs("src")
    add_files("src/BedrockInjector.cpp")
target_end()

target("BedrockLauncher")
    set_kind("binary")
    set_languages("c++20")
    set_symbols("debug")
    if is_plat("windows") then
        add_defines("NOMINMAX", "UNICODE", "_UNICODE")
        add_cxflags("/utf-8", "/W4")
        set_toolchains("clang-cl")
        add_ldflags("/SUBSYSTEM:WINDOWS", {force = true})
        add_syslinks("user32", "gdi32", "comctl32", "shell32", "advapi32", "ole32", "version", "kernel32")
    end
    add_includedirs("src")
    add_files("src/BedrockLauncher.cpp")
target_end()
