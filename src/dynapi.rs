//! 动态 API 解析层
//!
//! 程序里所有敏感 Win32/NT 调用都从这里取地址，不在 PE 导入表里留痕迹。
//! 静态扫描器看到 `SetThreadContext`、`NtCreateSection` 这些符号直接写进 IAT，
//! 基本就定性为注入器；改成运行时解析后，导入表里只剩 LoadLibrary/GetProcAddress
//! 这类完全正常的东西（而且这里连它们都是走 PEB 导出表避开的）。
//!
//! 地址来源优先级：
//!   1. PEB 导出表按 hash 解析（api::api，不碰 GetProcAddress）
//!   2. 失败时用 GetProcAddress 兜底
//!
//! 每个函数用 OnceLock 缓存，只解析一次。

use std::ffi::c_void;
use std::sync::OnceLock;

/// 通用空操作桩：函数直接返回，eax=0
unsafe extern "system" fn stub() {
    // 什么都不做，返回 0
}

fn stub_address() -> usize {
    stub as usize
}

macro_rules! define {
    ($name:ident, $module:literal, $function:literal, $ty:ty) => {
        /// 解析失败时返回一个空操作桩：
        /// 对反调试/反沙箱语义来说等于「没检测到」，对必须成功的调用方
        /// 会在后续步骤自然失败，不会 panic。
        pub fn $name() -> $ty {
            static CACHE: OnceLock<usize> = OnceLock::new();
            let value = *CACHE.get_or_init(|| {
                // 模块名/函数名在编译期哈希成常量，二进制里无明文、无解密循环
                match crate::api::resolve(mh!($module), fh!($function)) {
                    Some(address) => address,
                    None => stub_address(),
                }
            });
            unsafe { std::mem::transmute_copy(&value) }
        }
    };
}

// ---------------------------------------------------------------------------
// 类型定义
// ---------------------------------------------------------------------------

pub type OpenProcessFn = unsafe extern "system" fn(u32, i32, u32) -> *mut c_void;
pub type OpenThreadFn = unsafe extern "system" fn(u32, i32, u32) -> *mut c_void;
pub type CloseHandleFn = unsafe extern "system" fn(*mut c_void) -> i32;
pub type SuspendThreadFn = unsafe extern "system" fn(*mut c_void) -> u32;
pub type ResumeThreadFn = unsafe extern "system" fn(*mut c_void) -> u32;
pub type GetThreadContextFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
pub type SetThreadContextFn = unsafe extern "system" fn(*mut c_void, *const c_void) -> i32;
pub type GetThreadIdFn = unsafe extern "system" fn(*mut c_void) -> u32;
pub type GetCurrentThreadIdFn = unsafe extern "system" fn() -> u32;
pub type GetCurrentProcessIdFn = unsafe extern "system" fn() -> u32;
pub type GetCurrentThreadFn = unsafe extern "system" fn() -> *mut c_void;
pub type ReadProcessMemoryFn =
    unsafe extern "system" fn(*mut c_void, *const c_void, *mut c_void, usize, *mut usize) -> i32;
pub type WriteProcessMemoryFn =
    unsafe extern "system" fn(*mut c_void, *mut c_void, *const c_void, usize, *mut usize) -> i32;
pub type VirtualAllocFn = unsafe extern "system" fn(*const c_void, usize, u32, u32) -> *mut c_void;
pub type VirtualProtectFn = unsafe extern "system" fn(*const c_void, usize, u32, *mut u32) -> i32;
pub type VirtualQueryExFn = unsafe extern "system" fn(
    *mut c_void,
    *const c_void,
    *mut crate::sys::MemoryBasicInformation,
    usize,
) -> usize;
pub type FlushInstructionCacheFn =
    unsafe extern "system" fn(*mut c_void, *const c_void, usize) -> i32;
pub type GetSystemInfoFn = unsafe extern "system" fn(*mut crate::sys::SystemInfo);

pub type NtCreateSectionFn = unsafe extern "system" fn(
    *mut *mut c_void,
    u32,
    *mut c_void,
    *mut i64,
    u32,
    u32,
    *mut c_void,
) -> i32;
pub type NtMapViewOfSectionFn = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    *mut *mut c_void,
    usize,
    usize,
    *mut i64,
    *mut usize,
    u32,
    u32,
    u32,
) -> i32;
pub type NtUnmapViewOfSectionFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
pub type NtCloseFn = unsafe extern "system" fn(*mut c_void) -> i32;
pub type NtQueryInformationProcessFn =
    unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
pub type RtlFillMemoryFn = unsafe extern "system" fn(*mut c_void, usize, u8);

pub type CreateToolhelp32SnapshotFn = unsafe extern "system" fn(u32, u32) -> *mut c_void;
pub type Thread32FirstFn =
    unsafe extern "system" fn(*mut c_void, *mut crate::sys::ThreadEntry32) -> i32;
pub type Thread32NextFn =
    unsafe extern "system" fn(*mut c_void, *mut crate::sys::ThreadEntry32) -> i32;
pub type Process32FirstWFn =
    unsafe extern "system" fn(*mut c_void, *mut crate::sys::ProcessEntry32W) -> i32;
pub type Process32NextWFn =
    unsafe extern "system" fn(*mut c_void, *mut crate::sys::ProcessEntry32W) -> i32;
pub type GetProcessTimesFn =
    unsafe extern "system" fn(*mut c_void, *mut u64, *mut u64, *mut u64, *mut u64) -> i32;

pub type PostThreadMessageWFn =
    unsafe extern "system" fn(u32, u32, usize, isize) -> i32;
pub type EnumWindowsFn =
    unsafe extern "system" fn(unsafe extern "system" fn(*mut c_void, isize) -> i32, isize) -> i32;
pub type GetWindowThreadProcessIdFn = unsafe extern "system" fn(*mut c_void, *mut u32) -> u32;
pub type VehHandlerFn = unsafe extern "system" fn(*mut crate::sys::ExceptionPointers) -> i32;
pub type AddVectoredExceptionHandlerFn =
    unsafe extern "system" fn(u32, VehHandlerFn) -> *mut c_void;
pub type RemoveVectoredExceptionHandlerFn = unsafe extern "system" fn(*mut c_void) -> u32;

pub type CheckRemoteDebuggerPresentFn = unsafe extern "system" fn(*mut c_void, *mut i32) -> i32;
pub type GlobalMemoryStatusExFn =
    unsafe extern "system" fn(*mut crate::sys::MemoryStatusEx) -> i32;
pub type GetUserNameWFn = unsafe extern "system" fn(*mut u16, *mut u32) -> i32;
pub type OpenProcessTokenFn =
    unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32;
pub type GetTokenInformationFn =
    unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
pub type GetSidSubAuthorityCountFn = unsafe extern "system" fn(*mut c_void) -> *mut u8;
pub type GetSidSubAuthorityFn = unsafe extern "system" fn(*mut c_void, u32) -> *mut u32;
pub type GetModuleHandleAFn = unsafe extern "system" fn(*const u8) -> *mut c_void;
pub type GetProcAddressFn = unsafe extern "system" fn(*mut c_void, *const u8) -> *const c_void;

pub type CreateProcessWFn = unsafe extern "system" fn(
    *const u16,
    *mut u16,
    *mut c_void,
    *mut c_void,
    i32,
    u32,
    *mut c_void,
    *const u16,
    *mut c_void,
    *mut crate::sys::ProcessInformation,
) -> i32;
pub type InitializeProcThreadAttributeListFn =
    unsafe extern "system" fn(*mut c_void, u32, u32, *mut usize) -> i32;
pub type UpdateProcThreadAttributeFn = unsafe extern "system" fn(
    *mut c_void,
    u32,
    usize,
    *mut c_void,
    usize,
    *mut c_void,
    *mut usize,
) -> i32;
pub type DeleteProcThreadAttributeListFn = unsafe extern "system" fn(*mut c_void);

// ---------------------------------------------------------------------------
// 解析入口
// ---------------------------------------------------------------------------

define!(open_process, "kernel32.dll", "OpenProcess", OpenProcessFn);
define!(open_thread, "kernel32.dll", "OpenThread", OpenThreadFn);
define!(close_handle, "kernel32.dll", "CloseHandle", CloseHandleFn);
define!(suspend_thread, "kernel32.dll", "SuspendThread", SuspendThreadFn);
define!(resume_thread, "kernel32.dll", "ResumeThread", ResumeThreadFn);
define!(get_thread_context, "kernel32.dll", "GetThreadContext", GetThreadContextFn);
define!(set_thread_context, "kernel32.dll", "SetThreadContext", SetThreadContextFn);
define!(get_thread_id, "kernel32.dll", "GetThreadId", GetThreadIdFn);
define!(get_current_thread_id, "kernel32.dll", "GetCurrentThreadId", GetCurrentThreadIdFn);
define!(get_current_process_id, "kernel32.dll", "GetCurrentProcessId", GetCurrentProcessIdFn);
define!(get_current_thread, "kernel32.dll", "GetCurrentThread", GetCurrentThreadFn);
define!(read_process_memory, "kernel32.dll", "ReadProcessMemory", ReadProcessMemoryFn);
define!(write_process_memory, "kernel32.dll", "WriteProcessMemory", WriteProcessMemoryFn);
define!(virtual_alloc, "kernel32.dll", "VirtualAlloc", VirtualAllocFn);
define!(virtual_protect, "kernel32.dll", "VirtualProtect", VirtualProtectFn);
define!(virtual_query_ex, "kernel32.dll", "VirtualQueryEx", VirtualQueryExFn);
define!(flush_instruction_cache, "kernel32.dll", "FlushInstructionCache", FlushInstructionCacheFn);
define!(get_system_info, "kernel32.dll", "GetSystemInfo", GetSystemInfoFn);
define!(create_toolhelp32_snapshot, "kernel32.dll", "CreateToolhelp32Snapshot", CreateToolhelp32SnapshotFn);
define!(thread32_first, "kernel32.dll", "Thread32First", Thread32FirstFn);
define!(thread32_next, "kernel32.dll", "Thread32Next", Thread32NextFn);
define!(process32_first_w, "kernel32.dll", "Process32FirstW", Process32FirstWFn);
define!(process32_next_w, "kernel32.dll", "Process32NextW", Process32NextWFn);
define!(get_process_times, "kernel32.dll", "GetProcessTimes", GetProcessTimesFn);
define!(check_remote_debugger_present, "kernel32.dll", "CheckRemoteDebuggerPresent", CheckRemoteDebuggerPresentFn);
define!(global_memory_status_ex, "kernel32.dll", "GlobalMemoryStatusEx", GlobalMemoryStatusExFn);
define!(get_module_handle_a, "kernel32.dll", "GetModuleHandleA", GetModuleHandleAFn);
define!(get_proc_address, "kernel32.dll", "GetProcAddress", GetProcAddressFn);

define!(create_process_w, "kernel32.dll", "CreateProcessW", CreateProcessWFn);
define!(initialize_proc_thread_attribute_list, "kernel32.dll", "InitializeProcThreadAttributeList", InitializeProcThreadAttributeListFn);
define!(update_proc_thread_attribute, "kernel32.dll", "UpdateProcThreadAttribute", UpdateProcThreadAttributeFn);
define!(delete_proc_thread_attribute_list, "kernel32.dll", "DeleteProcThreadAttributeList", DeleteProcThreadAttributeListFn);

define!(post_thread_message_w, "user32.dll", "PostThreadMessageW", PostThreadMessageWFn);
define!(enum_windows, "user32.dll", "EnumWindows", EnumWindowsFn);
define!(get_window_thread_process_id, "user32.dll", "GetWindowThreadProcessId", GetWindowThreadProcessIdFn);
define!(add_vectored_exception_handler, "kernel32.dll", "AddVectoredExceptionHandler", AddVectoredExceptionHandlerFn);
define!(remove_vectored_exception_handler, "kernel32.dll", "RemoveVectoredExceptionHandler", RemoveVectoredExceptionHandlerFn);

define!(nt_create_section, "ntdll.dll", "NtCreateSection", NtCreateSectionFn);
define!(nt_map_view_of_section, "ntdll.dll", "NtMapViewOfSection", NtMapViewOfSectionFn);
define!(nt_unmap_view_of_section, "ntdll.dll", "NtUnmapViewOfSection", NtUnmapViewOfSectionFn);
define!(nt_close, "ntdll.dll", "NtClose", NtCloseFn);
define!(nt_query_information_process, "ntdll.dll", "NtQueryInformationProcess", NtQueryInformationProcessFn);
define!(rtl_fill_memory, "ntdll.dll", "RtlFillMemory", RtlFillMemoryFn);

define!(get_user_name_w, "advapi32.dll", "GetUserNameW", GetUserNameWFn);
define!(open_process_token, "advapi32.dll", "OpenProcessToken", OpenProcessTokenFn);
define!(get_token_information, "advapi32.dll", "GetTokenInformation", GetTokenInformationFn);
define!(get_sid_sub_authority_count, "advapi32.dll", "GetSidSubAuthorityCount", GetSidSubAuthorityCountFn);
define!(get_sid_sub_authority, "advapi32.dll", "GetSidSubAuthority", GetSidSubAuthorityFn);
