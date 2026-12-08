//! 调试日志（编译期门控）
//!
//! 所有日志宏在**未启用 `debug-log` feature** 时展开为空，参数不求值，
//! 字符串不会进入二进制。启用后仍受运行时环境变量控制：
//!   - `PPR_DEBUG`  -> 写 `%TEMP%/ppr_hijack.log`
//!   - `PPR_TRACE`  -> 写 `%TEMP%/ppr_trace.log`
//!
//! 使用：`cargo build --release --features debug-log`

// ---------------------------------------------------------------------------
// log!：格式参数形式，如 log!("x={}", v)
// ---------------------------------------------------------------------------

#[cfg(feature = "debug-log")]
macro_rules! log {
    ($($arg:tt)*) => {{
        if std::env::var_os("PPR_DEBUG").is_some() {
            let line = format!($($arg)*);
            let path = std::env::temp_dir().join("ppr_hijack.log");
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                let _ = writeln!(f, "{}", line);
            }
        }
    }};
}

#[cfg(not(feature = "debug-log"))]
macro_rules! log {
    ($($arg:tt)*) => {{}};
}

// ---------------------------------------------------------------------------
// diag!：表达式形式，如 diag!(&format!("x={}", v)) 或 diag!("字面量")
// ---------------------------------------------------------------------------

#[cfg(feature = "debug-log")]
macro_rules! diag {
    ($e:expr) => {{
        if std::env::var_os("PPR_DEBUG").is_some() || std::env::var_os("PPR_TRACE").is_some() {
            let line: String = $e.to_string();
            let path = std::env::temp_dir().join("ppr_hijack.log");
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                let _ = writeln!(f, "{}", line);
            }
        }
    }};
}

#[cfg(not(feature = "debug-log"))]
macro_rules! diag {
    ($($arg:tt)*) => {{}};
}

// ---------------------------------------------------------------------------
// trace_line!：表达式形式，写 ppr_trace.log
// ---------------------------------------------------------------------------

#[cfg(feature = "debug-log")]
macro_rules! trace_line {
    ($e:expr) => {{
        if std::env::var_os("PPR_TRACE").is_some() {
            let line: String = $e.to_string();
            let path = std::env::temp_dir().join("ppr_trace.log");
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                let _ = writeln!(f, "{}", line);
            }
        }
    }};
}

#[cfg(not(feature = "debug-log"))]
macro_rules! trace_line {
    ($($arg:tt)*) => {{}};
}
