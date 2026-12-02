package main

// belleke.exe's icon: windres (MinGW's, the same toolchain as the Windows
// build) compiles belleke.rc into rsrc_windows_amd64.syso, which Go links
// into every Windows amd64 build of this package and no other.
//go:generate x86_64-w64-mingw32-windres -O coff -o rsrc_windows_amd64.syso belleke.rc
