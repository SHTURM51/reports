#!/usr/bin/env python3
"""
aXUm stage API resolution, offline re-implementation (pure computation only).

Two layers were found in the stage (see roles-and-apihash.md):

1. Export-name hash (FUN_140010298 @0x140010298): CRC-32 with polynomial
   0x04C11DB7, MSB-first (non-reflected), init 0xFFFFFFFF, final NOT
   (CRC-32/BZIP2) over the LOWERCASED export name (without NUL).
2. The 32-bit constant that appears in the code is NOT that CRC directly.
   It is "encrypted": FUN_1400012f8(x) / FUN_1400013f8(x, b) run it through
   a 4-byte pipeline (FUN_140004538 @0x140004538):
     T (backward-sub pass, forward-sub pass) -> RC4(key, 4 bytes) -> T
   and the result is the CRC from (1). The RC4 key is a 20-byte key:
     FUN_1400012f8: fixed key  7c dc 92 e3 c2 21 c3 91 39 79 be d0 29 e0 22 15 45 0d 5d 69
     FUN_1400013f8: (blob ^ 0x51) ^ b   (b = second argument, per call site)

Usage: python -I apihash.py            -> prints table for common API names
       python -I apihash.py decode 0xd2c8b2cb [xorbyte]
"""
import struct
import sys

# ---------------------------------------------------------------- CRC layer
def _mk_table():
    t = []
    for i in range(256):
        c = i << 24
        for _ in range(8):
            c = ((c << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if c & 0x80000000 else (c << 1) & 0xFFFFFFFF
        t.append(c)
    return t

_T = _mk_table()


def crc_name(name: str) -> int:
    """Hash used for export-name comparison (lowercased, MSB-first CRC32, ~)."""
    c = 0xFFFFFFFF
    for b in name.lower().encode("ascii"):
        c = _T[((c >> 24) ^ b) & 0xFF] ^ ((c << 8) & 0xFFFFFFFF)
    return (~c) & 0xFFFFFFFF


# ------------------------------------------------------- constant-obfuscation
KEY_12F8 = struct.pack("<5I", 0xE392DC7C, 0x91C321C2, 0xD0BE7939, 0x1522E029, 0x695D0D45)
_BLOB_13F8 = bytes([0x40, 0xE5, 0x72, 0x6F, 0x34, 0x2D, 0x95, 0xE7, 0x60, 0xEC,
                    0x07, 0x10, 0x5B, 0x57, 0x6A, 0xDF, 0x21, 0x7B, 0x5F, 0xCB])


def key_13f8(b: int) -> bytes:
    return bytes((x ^ 0x51) ^ b for x in _BLOB_13F8)


def _T_pass(d):
    n = len(d)
    # loop 1: i=1..n-1: d[n-i-1] -= d[n-i]
    for i in range(1, n):
        d[n - i - 1] = (d[n - i - 1] - d[n - i]) & 0xFF
    # loop 2: i=1..n-1: d[i-1] -= d[i]
    for i in range(1, n):
        d[i - 1] = (d[i - 1] - d[i]) & 0xFF


def _T_inv(d):
    n = len(d)
    for i in range(n - 1, 0, -1):
        d[i - 1] = (d[i - 1] + d[i]) & 0xFF
    for k in range(1, n):
        d[k - 1] = (d[k - 1] + d[k]) & 0xFF


def _rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (key[i % len(key)] + j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray(data)
    for k in range(len(out)):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out[k] ^= S[(S[i] + S[j]) & 0xFF]
    return out


def decode_const(value: int, key: bytes = KEY_12F8) -> int:
    """Constant seen in code -> CRC32 of lowercased export name."""
    d = bytearray(struct.pack("<I", value))
    _T_pass(d)
    d = _rc4(key, d)
    _T_pass(d)
    return struct.unpack("<I", bytes(d))[0]


def encode_const(crc: int, key: bytes = KEY_12F8) -> int:
    """Inverse (used only to self-check the model)."""
    d = bytearray(struct.pack("<I", crc))
    _T_inv(d)
    d = _rc4(key, d)
    _T_inv(d)
    return struct.unpack("<I", bytes(d))[0]


# ------------------------------------------- JIT code-region decryption model
# FUN_140001538 (called via wrapper FUN_140001858) decrypts a function body in
# place between two 6-byte markers, FUN_1400114e8 re-encrypts it afterwards.
# Region key = KEY_12F8 with every dword XORed with ((p2 ^ p3) ^ 0x6dc57eb0),
# p2 = constant stored in the wrapper (local_80), p3 = value read from caller
# frame (local_7c). Markers are stored encrypted (T/RC4/T with the same key).
def region_key(p2: int, p3: int) -> bytes:
    k = ((p2 ^ p3) ^ 0x6DC57EB0) & 0xFFFFFFFF
    d = struct.unpack("<5I", KEY_12F8)
    return struct.pack("<5I", *[x ^ k for x in d])


def region_markers(p2: int, p3: int, start6: bytes, end6: bytes):
    """Return plaintext (start_marker, end_marker) searched for in the blob."""
    key = region_key(p2, p3)
    out = []
    for m in (start6, end6):
        d = bytearray(m)
        _T_pass(d)
        d = _rc4(key, d)
        _T_pass(d)
        out.append(bytes(d))
    return out[0], out[1]


def region_crypt(data: bytes, p2: int, p3: int, decrypt: bool = True) -> bytes:
    """Decrypt (or re-encrypt) the body bytes lying between the markers."""
    key = region_key(p2, p3)
    d = bytearray(data)
    if decrypt:
        _T_pass(d); d = _rc4(key, d); _T_pass(d)
    else:
        _T_inv(d); d = _rc4(key, d); _T_inv(d)
    return bytes(d)


# ------------------------------------------------------------------ API names
NAMES = """
LoadLibraryA LoadLibraryW LoadLibraryExA LoadLibraryExW GetProcAddress GetModuleHandleA GetModuleHandleW
VirtualAlloc VirtualAllocEx VirtualFree VirtualProtect VirtualProtectEx VirtualQuery VirtualQueryEx
CreateProcessA CreateProcessW CreateProcessInternalW CreateRemoteThread CreateRemoteThreadEx CreateThread
OpenProcess OpenThread WriteProcessMemory ReadProcessMemory ResumeThread SuspendThread SetThreadContext
GetThreadContext QueueUserAPC CreateFileMappingA CreateFileMappingW MapViewOfFile MapViewOfFileEx UnmapViewOfFile
CreateFileA CreateFileW ReadFile WriteFile CloseHandle Sleep SleepEx ExitProcess ExitThread TerminateProcess
GetCurrentProcess GetCurrentProcessId GetCurrentThread GetCurrentThreadId GetLastError GetTickCount
GetSystemTime GetLocalTime GetComputerNameA GetComputerNameW GetUserNameA GetUserNameW GetModuleFileNameA GetModuleFileNameW
GetCommandLineA GetCommandLineW CreateMutexA CreateMutexW CreateEventA CreateEventW WaitForSingleObject
WaitForMultipleObjects CreateToolhelp32Snapshot Process32First Process32Next Process32FirstW Process32NextW
Thread32First Thread32Next Module32First Module32Next HeapAlloc HeapFree GetProcessHeap HeapCreate
LocalAlloc LocalFree GlobalAlloc GlobalFree MultiByteToWideChar WideCharToMultiByte lstrcpyA lstrlenA
FlushInstructionCache GetSystemInfo IsWow64Process GetVersionExA GetVersionExW ExpandEnvironmentStringsA
DeleteFileA DeleteFileW GetTempPathA GetTempPathW GetFileSize SetFilePointer CreateDirectoryA
NtAllocateVirtualMemory NtFreeVirtualMemory NtProtectVirtualMemory NtWriteVirtualMemory NtReadVirtualMemory
NtMapViewOfSection NtUnmapViewOfSection NtCreateSection NtQueueApcThread NtQueueApcThreadEx NtResumeThread
NtSuspendThread NtSetContextThread NtGetContextThread NtCreateThreadEx NtCreateUserProcess NtOpenProcess
NtOpenThread NtClose NtQueryInformationProcess NtQuerySystemInformation NtDelayExecution NtTerminateProcess
NtCreateFile NtReadFile NtWriteFile NtCreateProcess NtCreateProcessEx NtTestAlert NtContinue
RtlCreateUserThread RtlAllocateHeap RtlFreeHeap RtlMoveMemory RtlZeroMemory RtlCopyMemory RtlGetVersion
RtlAdjustPrivilege RtlInitUnicodeString LdrLoadDll LdrGetProcedureAddress LdrGetDllHandle RtlExitUserThread
RtlCreateProcessParameters RtlCreateProcessParametersEx RtlDecompressBuffer RtlDosPathNameToNtPathName_U
NtDeviceIoControlFile NtQueryVirtualMemory NtWaitForSingleObject NtDuplicateObject NtOpenSection
WSAStartup WSACleanup WSASocketA WSASocketW socket connect send recv closesocket gethostbyname getaddrinfo
freeaddrinfo select ioctlsocket setsockopt getsockopt bind listen accept shutdown inet_addr htons ntohs
WSAGetLastError WSAConnect WSASend WSARecv gethostname sendto recvfrom GetAddrInfoW DnsQuery_A DnsQuery_W
DnsQuery_UTF8 DnsFree
InternetOpenA InternetOpenW InternetConnectA InternetConnectW HttpOpenRequestA HttpOpenRequestW
HttpSendRequestA HttpSendRequestW HttpQueryInfoA HttpQueryInfoW InternetReadFile InternetCloseHandle
InternetSetOptionA InternetSetOptionW InternetQueryOptionA InternetOpenUrlA InternetOpenUrlW
InternetCrackUrlA InternetGetConnectedState HttpAddRequestHeadersA
WinHttpOpen WinHttpConnect WinHttpOpenRequest WinHttpSendRequest WinHttpReceiveResponse WinHttpReadData
WinHttpCloseHandle WinHttpQueryHeaders WinHttpSetOption WinHttpQueryDataAvailable WinHttpAddRequestHeaders
WinHttpCrackUrl WinHttpGetIEProxyConfigForCurrentUser WinHttpWriteData
MessageBoxA MessageBoxW FindWindowA FindWindowW GetForegroundWindow GetWindowTextA GetAsyncKeyState
GetCursorPos GetSystemMetrics GetDC wsprintfA wsprintfW SetWindowsHookExA GetMessageA PostMessageA SendMessageA
RegOpenKeyExA RegOpenKeyExW RegSetValueExA RegSetValueExW RegQueryValueExA RegQueryValueExW RegCloseKey
RegCreateKeyExA RegCreateKeyExW RegDeleteValueA GetUserNameExA OpenProcessToken AdjustTokenPrivileges
LookupPrivilegeValueA GetTokenInformation CryptAcquireContextA CryptGenRandom CryptCreateHash CryptHashData
CryptDeriveKey CryptEncrypt CryptDecrypt CryptReleaseContext CreateProcessAsUserA CreateProcessWithTokenW
OpenSCManagerA CreateServiceA StartServiceA DuplicateTokenEx ImpersonateLoggedOnUser SetThreadToken
CryptStringToBinaryA CryptBinaryToStringA CryptUnprotectData CoInitializeEx CoCreateInstance
SHGetFolderPathA SHGetFolderPathW ShellExecuteA ShellExecuteW StrStrIA PathFileExistsA PathCombineA
URLDownloadToFileA GetAdaptersInfo GetIpAddrTable
AddVectoredExceptionHandler RtlAddVectoredExceptionHandler SetUnhandledExceptionFilter RaiseException
GetModuleFileNameExA K32GetModuleFileNameExW K32EnumProcesses K32EnumProcessModules EnumProcesses
QueryFullProcessImageNameA QueryFullProcessImageNameW GetProcessId GetFileAttributesA GetFileAttributesW
FindFirstFileA FindNextFileA FindClose GetVolumeInformationA GetDiskFreeSpaceExA GlobalMemoryStatusEx
OutputDebugStringA IsDebuggerPresent CheckRemoteDebuggerPresent SetEvent ResetEvent ReleaseMutex OpenMutexA
CreateNamedPipeA ConnectNamedPipe PeekNamedPipe DisconnectNamedPipe CreatePipe DuplicateHandle SetHandleInformation
InitializeCriticalSection EnterCriticalSection LeaveCriticalSection DeleteCriticalSection
TlsAlloc TlsGetValue TlsSetValue GetStartupInfoA GetStdHandle SetErrorMode SetLastError
CreateActCtxA ActivateActCtx CreateRemoteThread NtSetInformationThread NtSetInformationProcess
NtCreateKey NtOpenKey NtSetValueKey NtQueryValueKey RtlGetCurrentPeb RtlRandomEx RtlUnicodeToMultiByteN
RtlComputeCrc32 RtlWow64EnableFsRedirection NtCreateMutant NtOpenFile NtQueryInformationThread NtSetEvent
DbgBreakPoint DbgUiRemoteBreakin
""".split()


def table():
    rows = {}
    for n in dict.fromkeys(NAMES):
        rows[crc_name(n)] = n
    return rows


def lookup(const: int, xor_byte=None):
    """Return API name (or None) for a constant seen in code."""
    key = KEY_12F8 if xor_byte is None else key_13f8(xor_byte)
    crc = decode_const(const, key)
    return crc, table().get(crc)


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "decode":
        c = int(sys.argv[2], 0)
        b = int(sys.argv[3], 0) if len(sys.argv) > 3 else None
        crc, name = lookup(c, b)
        print(f"const=0x{c:08x} xor={b} -> crc=0x{crc:08x} name={name}")
    else:
        # self check of the model
        assert decode_const(encode_const(0x12345678)) == 0x12345678
        print("# name  crc32(lower)  const_for_FUN_1400012f8")
        for n in dict.fromkeys(NAMES):
            c = crc_name(n)
            print(f"{n:34s} 0x{c:08x}  0x{encode_const(c):08x}")
