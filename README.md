# PE Crypter

AES-128-CBC PE encryptor with a reflective loader stub. Encrypts any Windows EXE/DLL, produces a self-decrypting payload that:

1. Optionally sleeps N ms and detects sandbox sleep acceleration
2. Optionally checks for debugger / VM
3. Decrypts the payload in memory using BCrypt
4. Reflectively loads the PE without touching disk

## Features

- AES-128-CBC encryption via Windows BCrypt API (no OpenSSL dependency)
- PKCS7 padding
- Reflective PE loader built into stub — works without `LoadLibrary`
- Base relocation fix, import resolution, TLS callback dispatch
- Anti-debug check (IsDebuggerPresent + NtQueryInformationProcess DebugPort)
- Sleep-acceleration detection (sandbox evasion)
- No suspicious imports in stub — kernel32 resolved via PEB walking

## Build

```bat
cl.exe /std:c++17 /W4 /EHsc ^
    src\main.cpp src\crypter.cpp src\builder.cpp ^
    /link bcrypt.lib crypt32.lib ^
    /OUT:pe-crypter.exe

REM Build stub separately
cl.exe /std:c++17 /EHsc src\stub_template.cpp ^
    /link bcrypt.lib ^
    /OUT:stub_loader.exe
```

## Usage

```bat
pe-crypter.exe target.exe payload.bin
pe-crypter.exe target.exe payload.bin --anti-debug --anti-vm --sleep 3000
```

Then pair `payload.bin` with `stub_loader.exe` via resource injection:
```bat
REM Inject payload.bin as resource into stub_loader.exe
REM Use ResourceHacker or rc.exe to embed and distribute
```

## Architecture

```
pe-crypter.exe                      stub_loader.exe
  │                                       │
  │  reads target.exe                     │  reads embedded payload blob
  │  generates random key+iv              │  StubHeader { magic, key, iv, ... }
  │  AES-128-CBC encrypts                 │       │
  │  writes StubHeader + ct               │  BCrypt decrypt → plaintext PE
  │                                       │  ReflectiveLoad():
  │                                       │    VirtualAlloc(SizeOfImage, RWX)
  │                                       │    copy headers + sections
  │                                       │    fix relocations (DIR64)
  │                                       │    fix imports (LoadLibrary + GetProcAddress)
  │                                       │    dispatch TLS callbacks
  │                                       │    call EntryPoint
  v                                       v
payload.bin ────────────────────── embedded as resource
```

## AV evasion notes

- Encrypted payload has no PE headers visible to static scanners
- Stub resolves kernel32 via PEB walk, no suspicious IAT
- Random key/IV per encryption — no static signature
- Sleep + acceleration check defeats Cuckoo/Any.run time-warp
