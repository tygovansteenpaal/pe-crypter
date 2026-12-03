// language: C++17, file: crypter.cpp, target: Windows 10/11, MSVC
// AES-128-CBC PE encryption via Windows BCrypt API

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <vector>
#include <cstring>
#include "crypter.h"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")

void GenerateRandomBytes(uint8_t* buf, size_t len)
{
    HCRYPTPROV hProv = 0;
    CryptAcquireContextW(&hProv, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
    CryptGenRandom(hProv, (DWORD)len, buf);
    CryptReleaseContext(hProv, 0);
}

static BCRYPT_ALG_HANDLE OpenAES()
{
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0);
    BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE,
                      (PUCHAR)BCRYPT_CHAIN_MODE_CBC,
                      sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
    return hAlg;
}

bool AES128_CBC_Encrypt(
    const uint8_t* key, const uint8_t* iv,
    const uint8_t* plaintext, size_t len,
    std::vector<uint8_t>& ciphertext)
{
    BCRYPT_ALG_HANDLE hAlg = OpenAES();
    if (!hAlg) return false;

    BCRYPT_KEY_HANDLE hKey = nullptr;
    BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, (PUCHAR)key, AES_KEY_SIZE, 0);

    // Pad to block size
    size_t padLen = len + (AES_BLOCK - (len % AES_BLOCK));
    std::vector<uint8_t> padded(padLen, (uint8_t)(padLen - len));
    memcpy(padded.data(), plaintext, len);

    ciphertext.resize(padLen);
    uint8_t ivCopy[AES_IV_SIZE];
    memcpy(ivCopy, iv, AES_IV_SIZE);

    ULONG cbResult = 0;
    NTSTATUS s = BCryptEncrypt(
        hKey, padded.data(), (ULONG)padLen,
        nullptr, ivCopy, AES_IV_SIZE,
        ciphertext.data(), (ULONG)padLen,
        &cbResult, 0);

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    ciphertext.resize(cbResult);
    return s == 0;
}

bool AES128_CBC_Decrypt(
    const uint8_t* key, const uint8_t* iv,
    const uint8_t* ciphertext, size_t len,
    std::vector<uint8_t>& plaintext)
{
    BCRYPT_ALG_HANDLE hAlg = OpenAES();
    if (!hAlg) return false;

    BCRYPT_KEY_HANDLE hKey = nullptr;
    BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0, (PUCHAR)key, AES_KEY_SIZE, 0);

    plaintext.resize(len);
    uint8_t ivCopy[AES_IV_SIZE];
    memcpy(ivCopy, iv, AES_IV_SIZE);

    ULONG cbResult = 0;
    NTSTATUS s = BCryptDecrypt(
        hKey, (PUCHAR)ciphertext, (ULONG)len,
        nullptr, ivCopy, AES_IV_SIZE,
        plaintext.data(), (ULONG)len,
        &cbResult, 0);

    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);

    if (s != 0) return false;

    // Remove PKCS7 padding
    if (cbResult > 0) {
        uint8_t pad = plaintext[cbResult - 1];
        if (pad <= AES_BLOCK && pad <= cbResult)
            cbResult -= pad;
    }
    plaintext.resize(cbResult);
    return true;
}

CryptedPayload EncryptPE(const std::vector<uint8_t>& peData)
{
    CryptedPayload cp = { {}, {}, {}, 0, false };

    // Validate PE
    if (peData.size() < sizeof(IMAGE_DOS_HEADER)) return cp;
    auto* dos = (IMAGE_DOS_HEADER*)peData.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return cp;
    auto* nt = (IMAGE_NT_HEADERS*)(peData.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return cp;

    cp.isExecutable = (nt->FileHeader.Characteristics & IMAGE_FILE_DLL) == 0;
    cp.originalSize = (uint32_t)peData.size();

    GenerateRandomBytes(cp.key, AES_KEY_SIZE);
    GenerateRandomBytes(cp.iv,  AES_IV_SIZE);

    AES128_CBC_Encrypt(cp.key, cp.iv, peData.data(), peData.size(), cp.encryptedData);
    return cp;
}
