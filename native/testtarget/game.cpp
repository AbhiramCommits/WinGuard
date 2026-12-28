// Test target for the agent. It only ever changes its own memory, or that of a second copy
// of itself that it started, and then waits to be looked at.
//
//   game.exe <mode> <seconds> [dll]
//
//   clean      do nothing
//   load       load the DLL
//   brief      load the DLL and unload it at once
//   inject     start a clean copy and make it load the DLL from outside
//   patch      change one byte of code in a signed Windows DLL, in this process only
//   header     change the image size in this process's own PE header
//   private    put code in private memory
//   rwx        put code in private memory that is also writable
//   short      do nothing, for less than one sweep

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <string>

namespace
{

int Fail(const char* what)
{
    std::printf("%s failed: %lu\n", what, GetLastError());
    return 1;
}

int Inject(const std::wstring& seconds, const std::wstring& dll)
{
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring command = L"\"" + std::wstring(self) + L"\" clean " + seconds;

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(self, command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &startup, &child))
    {
        return Fail("CreateProcess");
    }

    Sleep(500);
    const SIZE_T bytes = (dll.size() + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(child.hProcess, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote == nullptr || !WriteProcessMemory(child.hProcess, remote, dll.c_str(), bytes, nullptr))
    {
        return Fail("WriteProcessMemory");
    }

    auto load = reinterpret_cast<LPTHREAD_START_ROUTINE>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));
    HANDLE thread = CreateRemoteThread(child.hProcess, nullptr, 0, load, remote, 0, nullptr);
    if (thread == nullptr)
    {
        return Fail("CreateRemoteThread");
    }

    WaitForSingleObject(thread, 5000);
    DWORD loaded = 0;
    GetExitCodeThread(thread, &loaded);
    CloseHandle(thread);
    std::printf("target pid %lu loaded %d\n", child.dwProcessId, loaded != 0);
    std::fflush(stdout);
    // The parent leaves, so only the copy with the extra DLL is there to be found.
    return loaded != 0 ? 0 : 1;
}

int Patch()
{
    HMODULE library = LoadLibraryW(L"version.dll");
    auto* code = library == nullptr
        ? nullptr
        : reinterpret_cast<BYTE*>(GetProcAddress(library, "GetFileVersionInfoSizeA"));
    DWORD before = 0;
    if (code == nullptr || !VirtualProtect(code, 1, PAGE_EXECUTE_READWRITE, &before))
    {
        return Fail("VirtualProtect");
    }

    *code = 0xC3; // ret
    VirtualProtect(code, 1, before, &before);
    return 0;
}

int Header()
{
    auto* base = reinterpret_cast<BYTE*>(GetModuleHandleW(nullptr));
    auto* pe = reinterpret_cast<IMAGE_NT_HEADERS*>(base + reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);
    DWORD before = 0;
    if (!VirtualProtect(pe, sizeof(*pe), PAGE_READWRITE, &before))
    {
        return Fail("VirtualProtect");
    }

    pe->OptionalHeader.SizeOfImage += 0x1000;
    VirtualProtect(pe, sizeof(*pe), before, &before);
    return 0;
}

int PrivateCode(DWORD protection)
{
    void* memory = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (memory == nullptr)
    {
        return Fail("VirtualAlloc");
    }

    std::memset(memory, 0xC3, 4096); // ret
    DWORD before = 0;
    if (!VirtualProtect(memory, 4096, protection, &before))
    {
        return Fail("VirtualProtect");
    }

    reinterpret_cast<void (*)()>(memory)();
    return 0;
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
    if (argc < 3)
    {
        std::printf("usage: game.exe <mode> <seconds> [dll]\n");
        return 2;
    }

    const std::wstring mode = argv[1];
    const DWORD wait = static_cast<DWORD>(_wtoi(argv[2])) * 1000;
    const std::wstring dll = argc > 3 ? argv[3] : L"";
    int result = 0;

    if (mode == L"load" || mode == L"brief")
    {
        HMODULE module = LoadLibraryW(dll.c_str());
        if (module == nullptr)
        {
            return Fail("LoadLibrary");
        }
        if (mode == L"brief")
        {
            FreeLibrary(module);
        }
    }
    else if (mode == L"inject")
    {
        return Inject(argv[2], dll);
    }
    else if (mode == L"patch")
    {
        result = Patch();
    }
    else if (mode == L"header")
    {
        result = Header();
    }
    else if (mode == L"private")
    {
        result = PrivateCode(PAGE_EXECUTE_READ);
    }
    else if (mode == L"rwx")
    {
        result = PrivateCode(PAGE_EXECUTE_READWRITE);
    }
    else if (mode != L"clean" && mode != L"short")
    {
        return 2;
    }

    if (result != 0)
    {
        return result;
    }

    std::printf("ready pid %lu\n", GetCurrentProcessId());
    std::fflush(stdout);
    Sleep(wait);
    return 0;
}
