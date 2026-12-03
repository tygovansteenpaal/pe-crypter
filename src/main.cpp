// language: C++17, file: main.cpp, target: Windows 10/11, MSVC
// PE Crypter CLI — encrypts a PE binary with AES-128-CBC, produces a self-decrypting stub

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include "crypter.h"

static void EnableAnsi()
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD m; GetConsoleMode(h, &m);
    SetConsoleMode(h, m | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
}

static std::vector<uint8_t> ReadFileBuf(const std::wstring& path)
{
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return {};
    auto sz = f.tellg(); f.seekg(0);
    std::vector<uint8_t> buf(sz);
    f.read(reinterpret_cast<char*>(buf.data()), sz);
    return buf;
}

static void Usage(const char* arg0)
{
    printf("Usage: %s <input.exe> <output.bin> [options]\n\n", arg0);
    printf("Options:\n");
    printf("  --anti-debug      Embed debugger check in stub\n");
    printf("  --anti-vm         Embed VM check in stub\n");
    printf("  --sleep <ms>      Sleep N ms before executing (sandbox evasion)\n");
    printf("  --no-sleep-check  Skip sleep acceleration detection\n");
}

int main(int argc, char* argv[])
{
    EnableAnsi();

    printf("\033[96m"
           " ____  _____    ____                  _\n"
           "|  _ \\| ____|  / ___|_ __ _   _ _ __ | |_ ___ _ __\n"
           "| |_) |  _|   | |   | '__| | | | '_ \\| __/ _ \\ '__|\n"
           "|  __/| |___  | |___| |  | |_| | |_) | ||  __/ |\n"
           "|_|   |_____|  \\____|_|   \\__, | .__/ \\__\\___|_|\n"
           "                          |___/|_|   AES-128-CBC Stub\n"
           "\033[0m\n");

    if (argc < 3) { Usage(argv[0]); return 0; }

    std::wstring inPath, outPath;
    CrypterConfig cfg = { false, false, false, true, 2000 };

    int n = MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, nullptr, 0);
    inPath.resize(n - 1); MultiByteToWideChar(CP_UTF8, 0, argv[1], -1, inPath.data(), n);
    n = MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, nullptr, 0);
    outPath.resize(n - 1); MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, outPath.data(), n);

    for (int i = 3; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--anti-debug")    cfg.antiDebug   = true;
        if (a == "--anti-vm")       cfg.antiVM      = true;
        if (a == "--no-sleep-check") cfg.sleepObfusc = false;
        if (a == "--sleep" && i+1 < argc) cfg.sleepMs = (uint32_t)atoi(argv[++i]);
    }

    printf("\033[96m[*]\033[0m Reading: %ls\n", inPath.c_str());
    auto peData = ReadFileBuf(inPath);
    if (peData.empty()) {
        printf("\033[91m[!] Cannot read file\033[0m\n");
        return 1;
    }
    printf("\033[96m[*]\033[0m Input size: %zu bytes\n", peData.size());

    printf("\033[96m[*]\033[0m Encrypting (AES-128-CBC)...\n");
    auto payload = EncryptPE(peData);
    if (payload.encryptedData.empty()) {
        printf("\033[91m[!] Encryption failed\033[0m\n");
        return 1;
    }

    printf("\033[96m[*]\033[0m Building stub...\n"
           "    Anti-debug: %s  |  Anti-VM: %s  |  Sleep: %ums\n",
           cfg.antiDebug ? "on" : "off",
           cfg.antiVM    ? "on" : "off",
           cfg.sleepMs);

    auto stub = BuildStub(payload, cfg);

    if (!WriteStub(stub, outPath)) {
        printf("\033[91m[!] Write failed\033[0m\n");
        return 1;
    }

    printf("\033[92m[+] Done: %ls (%zu bytes)\033[0m\n", outPath.c_str(), stub.size());
    printf("    Key: ");
    for (int i = 0; i < 16; i++) printf("%02X", payload.key[i]);
    printf("\n    IV:  ");
    for (int i = 0; i < 16; i++) printf("%02X", payload.iv[i]);
    printf("\n\n    Load with stub_template.exe — see README\n");
    return 0;
}
