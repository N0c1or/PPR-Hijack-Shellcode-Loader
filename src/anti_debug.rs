//! 反调试

use crate::api;
use crate::sys;
use std::ffi::c_void;
use std::mem;

/// 检测到调试器返回 true
pub fn detected() -> bool {
    // 1. PEB.BeingDebugged
    if api::being_debugged() {
        return true;
    }

    // 2. PEB.NtGlobalFlag（堆调试标志）
    if nt_global_flag() & 0x70 != 0 {
        return true;
    }

    // 3. 远程调试器（解析失败时跳过，不误判）
    if crate::api::resolve(mh!("kernel32.dll"), fh!("CheckRemoteDebuggerPresent")).is_some() {
        let mut present = 0i32;
        unsafe {
            crate::dynapi::check_remote_debugger_present()(
                crate::dynapi::get_current_process_id() as *mut c_void,
                &mut present,
            );
        }
        if present != 0 {
            return true;
        }
    }

    // 4. ProcessDebugPort（NtQueryInformationProcess 第 7 类）
    if !crate::api::resolve(mh!("ntdll.dll"), fh!("NtQueryInformationProcess")).is_some() {
        return false;
    }
    let mut port: usize = 0;
    let mut ret = 0u32;
    let status = unsafe {
        crate::dynapi::nt_query_information_process()(
            -1isize as *mut c_void,
            7,
            &mut port as *mut usize as *mut c_void,
            mem::size_of::<usize>() as u32,
            &mut ret,
        )
    };
    if status >= 0 && port != 0 {
        return true;
    }

    // 5. 当前线程的硬件断点寄存器
    hardware_breakpoints()
}

fn nt_global_flag() -> u32 {
    // x64 PEB 上 NtGlobalFlag 在 0xBC
    unsafe {
        let peb: *const u8;
        core::arch::asm!(
            "mov {}, gs:[0x60]",
            out(reg) peb,
            options(nostack, nomem, preserves_flags)
        );
        if peb.is_null() {
            return 0;
        }
        *(peb.add(0xBC) as *const u32)
    }
}

fn hardware_breakpoints() -> bool {
    unsafe {
        let mut ctx: sys::Context64 = mem::zeroed();
        ctx.context_flags = sys::CONTEXT_DEBUG_REGISTERS;
        if !get_current_context(&mut ctx) {
            return false;
        }
        ctx.dr0 != 0 || ctx.dr1 != 0 || ctx.dr2 != 0 || ctx.dr3 != 0
    }
}

/// 获取当前线程上下文（伪句柄 -2）
fn get_current_context(ctx: &mut sys::Context64) -> bool {
    type GetThreadContextFn = unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32;
    let address = crate::api::resolve(mh!("kernel32.dll"), fh!("GetThreadContext"));
    let function: Option<GetThreadContextFn> = address.map(|a| unsafe { mem::transmute(a) });
    match function {
        Some(function) => unsafe {
            function(-2isize as *mut c_void, ctx as *mut _ as *mut c_void) != 0
        },
        None => false,
    }
}

/// 反调试命中时静默退出
pub fn bail_if_debugged() {
    if crate::config::ANTI_DEBUG && detected() {
        std::process::exit(0);
    }
}
