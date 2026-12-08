# ppr-hijack

A Windows x64 thread-hijacking loader written in Rust. No `CreateRemoteThread`, no APC queue, no hooks. It borrows an existing thread in the target process, replaces the instruction and stack that thread is about to execute, and lets the OS carry the payload in through its own execution flow.

[中文文档](README-CN.md)

---

## Disclaimer

This project is for security research and education only:

- validating thread hijacking and ROP-based invocation in your own environment, authorized red-team engagements, penetration test labs, or CTF ranges;
- studying how EDR and AV products observe user-mode injection paths, for defensive engineering;
- learning Windows internals: PEB, the loader, export tables, thread contexts and ETW.

Strictly prohibited:

- running, distributing or deploying this tool on any device without the written authorization of its owner;
- unauthorized penetration testing, data theft, lateral movement or any destructive action;
- evading law enforcement or compliance audits.

The author accepts no liability for any direct or indirect damage arising from use of this project. You are responsible for confirming that your use complies with the laws of your jurisdiction and with your organization's authorization process. If you are unsure whether your use case is authorized, stop now.

Payloads bundled with this repository (`src/*.bin`, `shell/`) are demonstration code for validating the loading flow and are unrelated to any real malware.

---

## Why not the usual injection paths

Every mainstream user-mode shellcode path leaves a corresponding observation point:

| Technique | Observation point |
| --- | --- |
| `CreateRemoteThread` | A new thread appears in the process; `NtCreateThreadEx` is visible to ETW-TI |
| APC queue (`QueueUserAPC`) | The APC queue is kernel-maintained; user-mode hooks are easy to place |
| `SetWindowsHookEx` | A global hook DLL is mapped in; the module loader records it |
| Process hollowing | `NtUnmapViewOfSection` followed by image rewrite; a very distinctive pattern |

This project takes a different route: **create no thread, register no callback queue, and modify no code bytes.** It borrows an already-running thread, swaps the instruction and stack it is about to resume on, and lets the OS's own execution flow call the payload.

The cost is that the target must have at least one wakable thread, and thread context and timing must be handled precisely.

---

## Loading flow

This section gives the complete flow under the current `config.ini`, then describes each stage.

### 2.0 Complete flow under the current configuration

Current configuration:

| Key | Value |
| --- | --- |
| `target` | `mstsc.exe` |
| `payload` | `src/calc.bin` (276 bytes) |
| `inject_mode` | `spawn` |
| `trigger_method` | `callback` |
| `write_method` | `section` |
| `payload_sgn` | `true` (4 rounds) |
| `payload_cipher` | `chacha20` |
| `payload_encoding` | `uuid_pool` |
| `payload_random_key` | `true` |
| `ppid_spoof` | `true`, `ppid_parent = explorer.exe` |
| `stack_spoof` / `anti_debug` / `anti_sandbox` | `true` |
| `etw_patch` | `false` |
| `require_admin` | `false` (`asInvoker`) |

```mermaid
flowchart TD
    A["main()"] --> B{"ANTI_DEBUG<br/>anti_debug = true"}
    B -- hit --> X["exit(0)"]
    B -- pass --> C{"ANTI_SANDBOX<br/>anti_sandbox = true"}
    C -- hit --> X
    C -- pass --> D["ETW_PATCH = false<br/>skip etw::enable()"]
    D --> E["inject::run()"]

    E --> F["ppid::spawn_suspended mstsc.exe"]
    F --> F1["OpenProcess explorer.exe<br/>read token integrity level"]
    F1 --> F2{"parent integrity<br/>lower than self?"}
    F2 -- yes --> F3["skip spoofing<br/>plain CreateProcessW"]
    F2 -- no --> F4["UpdateProcThreadAttribute<br/>PARENT_PROCESS"]
    F3 --> G
    F4 --> G["CreateProcessW<br/>CREATE_SUSPENDED | CREATE_NO_WINDOW<br/>| EXTENDED_STARTUPINFO"]
    G --> H["pid + main thread handle<br/>target stopped at entry, no window created"]

    H --> I["gadget::discover<br/>scan MEM_IMAGE executable regions first"]
    I --> I1{"ret / park /<br/>rcx rdx r8 r9 all found?"}
    I1 -- no --> I2["fallback: scan all executable regions"]
    I2 --> J
    I1 -- yes --> J["hijacked thread =<br/>main thread handle from CreateProcessW"]

    J --> K["config::shellcode<br/>uuid_pool decode -> ChaCha20 decrypt<br/>-> truncate to 276 bytes"]
    K --> L["section::map_into<br/>executable = true, once = true"]
    L --> L1["NtCreateSection<br/>RWX, SEC_COMMIT"]
    L1 --> L2["local map RW<br/>write 24B thunk + 276B payload"]
    L2 --> L3["map into target RWX<br/>release local view"]
    L3 --> M["entry = thunk address<br/>payload = entry + 24"]

    M --> N["resolve EnumSystemLocalesA"]
    N --> O["hijack::hijack<br/>SuspendThread -> GetThreadContext<br/>write fake ROP stack -> SetThreadContext"]
    O --> P["resume_fully<br/>loop ResumeThread to drain suspend count"]
    P --> Q["PostThreadMessage WM_NULL<br/>wake the blocked thread"]
    Q --> R["target thread enters the ROP chain"]

    R --> R1["ret -> pop rcx / rdx / r8 / r9<br/>load payload, LCID_SUPPORTED"]
    R1 --> R2["EnumSystemLocalesA<br/>payload passed as callback pointer"]
    R2 --> R3["OS enumerates locales, calls the callback"]
    R3 --> R4["thunk first call: set flag -> jmp payload"]
    R3 --> R6["thunk later calls: plain ret"]
    R4 --> R5["calc.bin runs"]
    R5 --> S
    R6 --> S["returns to jmp $<br/>the park address"]

    S --> T{"wait_park 2500ms"}
    T -- parked --> U["restore original context<br/>thread resumes its old job"]
    T -- timeout --> V["thread owned by the payload<br/>no restore, to avoid yanking it"]
```

The current payload `calc.bin` returns on its own, so the `restore` branch is the normal outcome.

### 2.1 Stage 0: compile time

All payload transformations happen at build time; runtime only reverses them.

```
raw payload
  -> SGN polymorphic encoding (fresh decoder stub each round)
  -> ChaCha20 / AES-256-CBC (key and nonce randomized per build)
  -> encoding (uuid / uuid_pool / hex / raw)
  -> emitted as constants into OUT_DIR/config.rs
```

`build.rs` also generates:

- **Application manifest**: `requestedExecutionLevel` follows `require_admin`; `uiAccess` is pinned to `false` (otherwise a signature is required).
- **Version resource**: impersonates the target program's own description, consistent with the process name and the spoofed parent.
- **`HASH_SALT`**: a random `u32` regenerated on every `build.rs` run, mixed into the API-name hash.

`config.ini` is read only at this stage. The artifact contains constants; there is no configuration file I/O at runtime.

### 2.2 Stage 1: runtime bootstrap

```
environment checks (anti-debug -> anti-sandbox, silent exit(0) on hit)
-> optional ETW suppression
-> inject::run()
```

The checks run first so that nothing interacts with the target before the environment has been validated.

### 2.3 Stage 2: acquiring the target process

`inject_mode` selects the source:

- `spawn`: `CreateProcessW` with `CREATE_SUSPENDED`. The main thread sits at the entry point; none of the target's own initialization (window, message pump, dependency loading) has run. The payload takes over execution here, so no window ever appears and there is no "injection interrupted initialization" race.
- `attach`: `CreateToolhelp32Snapshot` enumeration, picking a running instance per `attach_pick`. The target is fully initialized by then, so injection waits for its window to appear.
- `auto`: `attach` first, fall back to `spawn`.

`OpenProcess(PROCESS_ALL_ACCESS)` provides the handle.

### 2.4 Stage 3: gadget scanning

Four kinds of addresses are located in the target's executable memory:

- **`ret`**: the byte `0xC3`.
- **Park**: `EB FE` or `E9 FB FF FF FF`. Note that `E9 00 00 00 00` must not be matched: that jumps to the next instruction, it does not self-loop.
- **Argument-popping gadgets**: `pop rcx / pop rdx / pop r8 / pop r9`, optionally followed by more `pop`s, ending in `C3`. The number of extra pops is recorded so the chain can insert the right number of placeholders.

Scanning happens in two passes: `MEM_IMAGE` (loaded modules) first, then all executable regions. The reason is practical: `MEM_PRIVATE` regions may still hold a payload from a previous run, so `ret` or `pop` gadgets get matched inside the payload and the resulting offsets are unstable across runs.

### 2.5 Stage 4: choosing the thread to hijack

- Suspended mode: the main thread handle returned by `CreateProcessW` is used directly. It has never executed target code, making it the cleanest execution vehicle.
- Non-suspended mode: threads are enumerated, and **threads owning top-level windows are avoided** (`EnumWindows` + `GetWindowThreadProcessId`). Hijacking a window thread stops the message pump, and Task Manager immediately shows "Not Responding", which is the most visible failure mode.
- Each candidate is probed with a full remote call to `GetCurrentThreadId` at its real address; only threads that park in time are usable.

The probe address must be resolved at runtime: under MSVC, `GetCurrentThreadId as usize` is the real kernel32 address, but under MinGW it is a thunk in the loader's own IAT, and writing that into the target's `RIP` crashes instantly.

### 2.6 Stage 5: writing the payload

Two modes, selected by `write_method`.

**`section` (default)**

```
NtCreateSection(PAGE_EXECUTE_READWRITE, SEC_COMMIT)
  -> NtMapViewOfSection into this process (PAGE_READWRITE, for memcpy only)
  -> memcpy the payload (local copy, no cross-process write)
  -> NtMapViewOfSection into the target (PAGE_EXECUTE_READWRITE)
  -> unmap the local view
```

The kernel sees only two or three memory-mapping events and no `NtWriteVirtualMemory` record. The target's view is an independent reference and stays valid after the loader closes the section handle. Writing requires no thread hijacking either, which keeps "writing memory" and "swapping context" from stacking on the same thread.

Access uses `SECTION_MAP_READ|WRITE|EXECUTE` rather than `SECTION_ALL_ACCESS`: the latter includes `STANDARD_RIGHTS_REQUIRED`, and mapping an anonymous section into the current process with it fails with `ACCESS_DENIED`. The creation protection must be `PAGE_EXECUTE_READWRITE`, because mapping protection cannot exceed creation protection.

**`rtlfill`**: byte-by-byte remote calls to `RtlFillMemory`. It bypasses `WriteProcessMemory` API hooks, but one remote call per byte produces hundreds of kernel-side `NtWriteVirtualMemory` events, which is itself a strong signature, and timing is far more fragile. Kept for comparison only.

### 2.7 Stage 6: triggering

**`callback`**

The hijacked thread calls `EnumSystemLocalesA(payload, LCID_SUPPORTED)` with the payload address as the callback pointer. The OS calls the payload through its own `call`, so the top of the stack holds a legitimate return address inside kernel32 and the backtrace looks natural.

One problem must be handled here: `EnumSystemLocalesA` calls the same pointer once per supported locale (about 200 times on this machine). A resident payload does not return; it consumes the thread on the first call, and later calls land somewhere inside the payload, freezing the whole process.

The fix is a **24-byte one-shot thunk** placed in front of the payload (`section.rs::build_once_thunk`):

```
+0   cmp  byte [rip+flag], 0
+7   jne  +9          -> already ran, plain ret
+9   mov  byte [rip+flag], 1
+16  jmp  +6          -> jump into the payload on first call
+18  ret
+20  flag = 0
+24  payload
```

The thunk uses RIP-relative addressing only, so it can be assembled in the loader and mapped as a whole. **No post-mapping cross-process patching is needed**, which would otherwise defeat the "no cross-process memory writes" property of the section method.

**`hijack`**

`RIP` is pointed straight at the payload. Simple, but the top of the stack is left holding the `jmp $` park address, which looks unnatural in a backtrace.

### 2.8 Stage 7: context hijacking

```
SuspendThread
  -> GetThreadContext (consistent snapshot)
  -> write the fake ROP stack at [rsp-0x100, 16-byte aligned)
  -> SetThreadContext: RIP = ret gadget, RSP = fake stack top
  -> ResumeThread
```

Fake stack layout (`S` is the stack top):

```
RIP = bare ret                ; pops [S] into RIP
S+0   pop rcx gadget
S+1   arg 0
S+2   pop rdx gadget
S+3   arg 1
S+4   pop r8 gadget
S+5   arg 2
S+6   pop r9 gadget
S+7   arg 3 (extra placeholders interleaved)
S+8   function                ; target function
S+9   park (jmp $)            ; lands here after the function returns
S+10  x64 shadow space (4 slots)
S+14  frame1 / frame2         ; stack spoofing data
```

Three non-obvious constraints:

1. **Arguments must be loaded from the stack, not passed in registers.** When a suspended thread resumes, the kernel reloads `RCX/RDX/R8/R9`, overwriting whatever `SetThreadContext` wrote. Only `RIP` and `RSP` survive reliably.
2. **Stack alignment.** Function entry requires `RSP % 16 == 8`. Each `ret` increases `RSP` by 8, so at `stack[idx]` we have `RSP = S + 8(idx+1)`; for the condition to hold on entry to `function`, the slot index of `function` must be even. If it is odd, prepend an extra `ret` to fix the alignment.
3. **The park address is `jmp $`.** It keeps execution in place after the function returns instead of running off into stack data.

### 2.9 Stage 8: wake-up and teardown

`SetThreadContext` takes effect only once the thread returns to user mode; a thread blocked in `NtWaitForSingleObject` or `GetMessage` will not see the new context immediately. The thread must be woken:

- `PostThreadMessageW(tid, WM_NULL, 0, 0)`, up to 20 times.
- `wait_park` polling: each iteration does `SuspendThread -> GetThreadContext -> ResumeThread`; `RIP == park` means the payload has returned.

Teardown depends on the outcome:

- Payload returned: `restore()` writes the original context back and the thread resumes its old job.
- Payload resident: after the timeout, **no** restore. The thread now belongs to the payload, and restoring would yank the running payload off the thread.

One more detail for suspended targets: the main thread's suspend count is 1, and `SuspendThread`/`ResumeThread` pairs inside the hijack flow do not clear it. The count must be drained with a loop of `ResumeThread` calls after release before the thread actually starts executing.

---

## Evasion design

The premise: every measure here **reduces the observable surface**, it does not provide stealth. Whether a given product and version detects the result is an empirical question, and each item below lists its limits.

### 3.1 Resolve sensitive APIs at runtime

**Problem**: `SetThreadContext`, `NtCreateSection` and `NtMapViewOfSection` in the import table identify the binary as an injector at a glance.

**Approach**:

```
gs:[0x60] -> PEB
-> walk PEB->Ldr->InLoadOrderModuleList, match module name hash, take DllBase
-> parse PE headers by hand: e_lfanew -> OptionalHeader -> DataDirectory[0] (offset 0x70)
-> walk AddressOfNames / AddressOfNameOrdinals / AddressOfFunctions
-> match function name hashes
```

All 48 functions are cached in `dynapi.rs` with `OnceLock`. A failed resolution returns a no-op stub so callers never panic.

Details that matter:

- `DataDirectory[0]` is at offset `0x70` in PE32+, not `0x88` (`0x88` is the Security directory). Getting this wrong parses the certificate directory as the export table and yields garbage function addresses.
- **Forwarded exports must be handled**: per the PE specification, if the RVA in `AddressOfFunctions` falls inside the export directory itself, that location holds a `"DLL.FuncName"` string rather than code. Calling it as a function crashes. Split on `.` and resolve recursively in the target module.
- A failed resolution means "unknown", not "not detected". The anti-debug and anti-sandbox checks query `resolve()` first, otherwise stub return values get misread as sandbox traits (for example, a stubbed `GetSystemInfo` returns an all-zero structure, and `number_of_processors == 0` looks like a single-core sandbox, causing an immediate exit).

### 3.2 Keep function names out of the binary

**Problem**: runtime resolution normally needs name strings, so literals like `"SetThreadContext"` stay in `.rdata`.

**Approach**: function names are folded into `u32` constants at **compile time** by `const fn` (the `mh!`/`fh!` macros in `hashes.rs`). The runtime only compares `u32` values. There are no function names in the binary and no decoding step at all.

Why not encrypted strings plus runtime decryption:

- Static signature. Ciphertext blocks and decrypt loops are a textbook packing trait, which tends to attract generic heuristic engines.
- Equivalent effect. Compile-time hashing removes both the plaintext and the decryptor from view.

Why FNV-1a (`xor` + `mul`) rather than ror13 (`ror` + `add`): ror13 is a classic shellcode-loader fingerprint, and the byte pattern of `ror 13` is itself matchable. The hash basis is mixed with a per-build random `HASH_SALT`, so the constants differ between builds of the same source and fixed signatures do not line up.

### 3.3 Anti-debugging

Five checks, any hit calls `exit(0)`:

| Check | Location |
| --- | --- |
| `PEB.BeingDebugged` | `PEB+0x02` |
| `PEB.NtGlobalFlag` | `PEB+0xBC`, `& 0x70 != 0` |
| `CheckRemoteDebuggerPresent` | remote debugger attached |
| `ProcessDebugPort` | `NtQueryInformationProcess` class 7, non-zero means debugged |
| Debug registers of the current thread | any of `DR0..DR3` non-zero |

The hardware-breakpoint check also constrains ETW suppression: both need the debug registers, so with `etw_patch` enabled this check needs adjusting.

### 3.4 Anti-sandbox

Three categories of evidence: insufficient resources, an unreal environment, analysis tooling present.

- **Resources**: fewer than 2 processors, less than 2 GB physical memory.
- **Time**: uptime under 10 minutes (sandboxes are usually fresh instances).
- **Identity**: username matching common sandbox/test accounts such as `sandbox`, `cuckoo`, `wdagutilityaccount`, `admin`.
- **Modules**: loaded modules containing `sbiedll.dll`, `snxhk.dll`, `SxIn.dll`, `vmcheck.dll`, `wpespy.dll` and similar sandbox/analysis/AV components.

Each category first confirms that its API resolved successfully, for the same reason as above.

### 3.5 Parent process spoofing

`UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS)` makes the new process report the chosen process as its parent, hiding the "launched by the loader" relationship.

Three easy-to-hit pitfalls:

- **The attribute-list buffer must be 8-byte aligned.** `STARTUPINFOEXW` contains pointer fields; a `Vec<u8>` allocation is not aligned, so `CreateProcessW` reads a misaligned `lpAttributeList` and fails with `ERROR_INVALID_HANDLE(6)`. Allocate as `Vec<u64>`.
- **Parent handle lifetime.** The attribute list stores the handle value; it must stay open until after `CreateProcessW` returns.
- **Without an attribute list, `cb` must be the plain `STARTUPINFO` size of 104**, not the `STARTUPINFOEXW` size of 112, or `CreateProcessW` rejects the mismatched structure.

**Token demotion**: after spoofing, the child uses **the spoofed parent's token**. Running elevated and spoofing `explorer.exe` (Medium integrity) demotes the child to Medium. The start path therefore compares the two tokens' integrity levels (`OpenProcessToken` + `GetTokenInformation(TokenIntegrityLevel)` + SID sub-authority) and skips the spoof when the parent is lower than the loader, letting the child inherit its own token.

Any failure along the spoofing path (opening the parent, initializing the attribute list, updating the attribute, `CreateProcessW` with attributes) falls back to a retry without attributes, so the target is always launched instead of failing silently.

### 3.6 Stack spoofing

After `SetThreadContext` the top of the stack is a fabricated ROP stack, and the frames above it are not credible. `stack.rs` scans the prologues of `BaseThreadInitThunk` and `RtlUserThreadStart` for `FF 15` (indirect call) or `E8` (direct call) and takes the following address as a return address that genuinely exists in a legitimate module's code section, then lays those values out after the shadow space.

These frames are only consumed as data by the `pop` gadgets; they are never executed. This is a simplified implementation, not full call-stack forgery, which would require constructing complete unwind information.

### 3.7 ETW user-mode suppression

The reason not to patch the prologue of `NtTraceEvent`: it is a syscall stub, and `EtwEventWrite` inlines `mov eax, SSN; syscall` directly, so patching it has no effect. Patching `.text` bytes is also visible to integrity checks.

Approach:

1. Resolve the real entry points of `EtwEventWrite`, `EtwEventWriteFull`, `EtwEventWriteString`, `EtwEventWriteEx`.
2. Load them into `DR0..DR3` and set only the `L0..L3` local-enable bits in `DR7`, clearing the RW/LEN configuration bits.
3. On a hit the CPU raises `EXCEPTION_SINGLE_STEP`; the VEH fakes the return: `RIP = [RSP]`, `RSP += 8`, `RAX = 0`.
4. Before reading `[RSP]`, verify the stack pointer is in user space and the return address is non-zero and outside the stack region, to avoid a second exception.

Limits:

- Hardware breakpoints are **per-thread**, so only threads that called `enable()` are covered.
- All four debug registers are consumed, conflicting with debuggers and with the register check in the anti-debug path.
- Only user-mode ETW is affected. ETW-TI events are produced directly by the kernel and cannot be intercepted from user mode.

### 3.8 Other observable surfaces

- **Import table**: apart from the few symbols statically imported by the CRT and Rust std, no injection-related functions appear. The `dynamic_api` key is inert; all sensitive calls go through runtime resolution.
- **Logging**: `log!`/`diag!` expand to nothing unless the `debug-log` feature is enabled; arguments are not evaluated and strings do not enter the binary. Error returns are likewise short codes.
- **Resources**: the version resource impersonates the target program's description, consistent with `ppid_parent` and the process name.
- **No file I/O**: configuration is fixed at compile time and the payload is embedded; nothing is decrypted to disk at runtime.

---

## Compile-time configuration

`build.rs` reads `config.ini` and generates `OUT_DIR/config.rs`; recompile to apply changes.

| Key | Purpose |
| --- | --- |
| `target` | target executable name |
| `inject_mode` | `spawn` / `attach` / `auto` |
| `attach_pick` | `first` / `newest` / `oldest` |
| `trigger_method` | `hijack` / `callback` |
| `write_method` | `rtlfill` / `section` |
| `payload` | raw payload path |
| `payload_sgn` / `payload_sgn_rounds` | SGN toggle and rounds |
| `payload_cipher` | `chacha20` / `aes256` |
| `payload_encoding` | `uuid` / `uuid_pool` / `hex` / `raw` |
| `payload_random_key` | randomize the key per build |
| `anti_debug` / `anti_sandbox` | environment checks |
| `ppid_spoof` / `ppid_parent` | parent process spoofing |
| `stack_spoof` | stack spoofing |
| `etw_patch` | ETW suppression |
| `require_admin` | manifest execution level |

`uuid_pool` distributes payload UUIDs across several wrapper functions (1-3 each, group count computed from payload length), with noise drawn from the 175 real Windows system GUIDs in `guid_pool.txt`. Compared with a contiguous UUID array, the longest evenly spaced run is much shorter.

---

## Building

MSVC (statically linked CRT, no VC runtime dependency):

```
cargo build --release
```

`.cargo/config.toml` already enables `+crt-static`.

GNU:

```
cargo build --release --target x86_64-pc-windows-gnu
```

`build.rs` adapts to `rc.exe` and `windres` (MinGW needs `--preprocessor=cat`).

Debug logging is compiled out by default. To enable:

```
cargo build --release --features debug-log
```

Then set `PPR_DEBUG=1` / `PPR_TRACE=1` at runtime; logs are written to `%TEMP%`.

---

## Layout

```
build.rs            config parsing, payload transforms, resource generation, HASH_SALT
config.ini          compile-time configuration
guid_pool.txt       GUID pool for uuid_pool
src/main.rs         entry point, environment checks, ETW init
src/config.rs       generated configuration constants
src/api.rs          PEB walk, export table parsing, FNV hashing
src/hashes.rs       compile-time hash macros mh!/fh!
src/dynapi.rs       runtime resolution and caching for 48 sensitive APIs
src/sys.rs          FFI declarations and structures
src/payload.rs      payload decoding and decryption
src/anti_debug.rs   anti-debugging
src/anti_sandbox.rs anti-sandbox
src/ppid.rs         process creation, parent spoofing, token integrity
src/gadget.rs       gadget scanning
src/hijack.rs       thread enumeration, context hijacking, remote calls, park polling
src/section.rs      section mapping and one-shot thunk
src/stack.rs        stack spoofing data
src/etw.rs          ETW suppression (hardware breakpoints + VEH)
src/inject.rs       main injection flow
src/logging.rs      compile-time gated logging macros
shell/              MessageBoxA demonstration payload (C source)
```

---

## Limitations

- **x64 only.** The ROP chain, context structures and PEB offsets are all x64-specific.
- **Requires a wakable thread.** Pure service processes with no usable thread cannot be triggered.
- **`callback` depends on `EnumSystemLocalesA` behavior.** Resident payloads need the one-shot thunk or should use `hijack`; the `rtlfill` path has no thunk and the payload must return.
- **Stack spoofing is a simplified implementation.** Only stack data is fabricated; no full unwind information is built.
- **ETW suppression covers only threads that called `enable()`, and only user mode.**
- **Surfaces not covered**: kernel ETW-TI, callbacks such as `PsSetCreateThreadNotifyRoutine`, memory scanning (the decrypted section mapping remains readable inside the target process), and ELAM/AV filter drivers.
- This document makes no claim about detection results from any AV engine; verdicts vary with sample, engine version and time.
