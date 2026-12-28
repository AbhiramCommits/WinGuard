// A DLL that does nothing. It stands in for a module that should not be there.
#include <windows.h>

BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID)
{
    return TRUE;
}

extern "C" __declspec(dllexport) int harmless_answer()
{
    return 42;
}
