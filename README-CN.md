# ppr-hijack

Windows x64 线程劫持加载器，Rust 实现。不使用 `CreateRemoteThread`、APC 队列或任何钩子，改为在目标进程已有线程上就地构造 ROP 栈完成载荷调用，通过 `PostThreadMessage` 唤醒被劫持线程。

---

## 免责声明

本项目为安全研究与教学用途，具体包括：

- 在自有环境或明确授权的红队评估、攻防演练、CTF 靶场中验证线程劫持与 ROP 调用的实现细节；
- 研究 EDR/AV 对用户态注入流程的检测与规避方式，用于防御侧能力建设；
- 学习 Windows 内部机制（PEB、加载器、导出表、线程上下文、ETW）。

明确禁止：

- 在未获得系统所有者书面授权的任何设备上运行、分发或部署本工具；
- 用于未经授权的渗透测试、数据窃取、横向移动或任何破坏性操作；
- 用于规避执法或合规审计。

作者不对因使用本项目造成的任何直接或间接损失承担责任。使用者应自行确保其行为符合所在国家/地区的法律法规，以及组织内部的授权流程。若你不确定自己的使用场景是否被授权，请立即停止使用。

随仓库附带的载荷（`src/*.bin`、`shell/`）仅为验证加载流程的演示代码，与任何真实恶意软件无关。

---

## 一、为什么不用常规注入方式

用户态执行 shellcode 的主流通路各自对应一个内核侧观测点：

| 方式 | 观测点 |
| --- | --- |
| `CreateRemoteThread` | 进程内出现新线程，`NtCreateThreadEx` 可被 ETW-TI 记录 |
| APC 队列（`QueueUserAPC`） | 线程的 APC 队列由内核维护，用户态钩子易拦 |
| `SetWindowsHookEx` | 全局钩子 DLL 注入，模块加载器有记录 |
| 进程镂空 | `NtUnmapViewOfSection` + 重写映像，行为特征极强 |

本项目的路径是：**不创建任何线程，不注册任何回调队列，不修改任何代码字节**。借用一个已存在的线程，把它即将执行的指令和栈换掉，让系统自己的执行流把载荷带进去。

代价是需要目标进程至少有一个可唤醒线程，且必须精确处理线程上下文与时序。

---

## 二、加载流程

本节先给出当前 `config.ini` 下的完整流程，再按阶段说明实现细节。

### 2.0 当前配置下的完整流程

当前配置：

| 配置项 | 值 |
| --- | --- |
| `target` | `mstsc.exe` |
| `payload` | `src/calc.bin`（276 字节） |
| `inject_mode` | `spawn` |
| `trigger_method` | `callback` |
| `write_method` | `section` |
| `payload_sgn` | `true`（4 轮） |
| `payload_cipher` | `chacha20` |
| `payload_encoding` | `uuid_pool` |
| `payload_random_key` | `true` |
| `ppid_spoof` | `true`，`ppid_parent = explorer.exe` |
| `stack_spoof` / `anti_debug` / `anti_sandbox` | `true` |
| `etw_patch` | `false` |
| `require_admin` | `false`（`asInvoker`） |

流程图（运行时，按当前配置）：

```mermaid
flowchart TD
    A["main() 入口"] --> B{"ANTI_DEBUG<br/>anti_debug = true"}
    B -- 命中 --> X["exit(0)<br/>静默退出"]
    B -- 通过 --> C{"ANTI_SANDBOX<br/>anti_sandbox = true"}
    C -- 命中 --> X
    C -- 通过 --> D["ETW_PATCH = false<br/>跳过 etw::enable()"]
    D --> E["inject::run()"]

    E --> F["ppid::spawn_suspended mstsc.exe"]
    F --> F1["OpenProcess explorer.exe<br/>读取令牌完整性"]
    F1 --> F2{"父进程完整性<br/>低于自身？"}
    F2 -- 是 --> F3["跳过伪造<br/>直接 CreateProcessW"]
    F2 -- 否 --> F4["UpdateProcThreadAttribute<br/>PARENT_PROCESS"]
    F3 --> G
    F4 --> G["CreateProcessW<br/>CREATE_SUSPENDED | CREATE_NO_WINDOW<br/>| EXTENDED_STARTUPINFO"]
    G --> H["返回 pid + 主线程句柄<br/>目标停在入口，未建任何窗口"]

    H --> I["gadget::discover<br/>先扫 MEM_IMAGE 可执行区"]
    I --> I1{"ret / park /<br/>rcx rdx r8 r9 找齐？"}
    I1 -- 否 --> I2["回退：扫描全部可执行区"]
    I2 --> J
    I1 -- 是 --> J["被劫持线程 = CreateProcessW<br/>返回的主线程句柄"]

    J --> K["config::shellcode<br/>uuid_pool 还原 → ChaCha20 解密<br/>→ 截断至 276 字节"]
    K --> L["section::map_into<br/>executable = true, once = true"]
    L --> L1["NtCreateSection<br/>RWX, SEC_COMMIT"]
    L1 --> L2["本地映射 RW<br/>写入 24B 跳板 + 276B 载荷"]
    L2 --> L3["目标进程映射 RWX<br/>撤销本地视图"]
    L3 --> M["entry = 跳板地址<br/>payload = entry + 24"]

    M --> N["resolve EnumSystemLocalesA"]
    N --> O["hijack::hijack<br/>SuspendThread → GetThreadContext<br/>写伪造 ROP 栈 → SetThreadContext"]
    O --> P["resume_fully<br/>循环 ResumeThread 清空挂起计数"]
    P --> Q["PostThreadMessage WM_NULL<br/>唤醒阻塞线程"]
    Q --> R["目标线程进入 ROP 链"]

    R --> R1["ret → pop rcx / rdx / r8 / r9<br/>加载 payload, LCID_SUPPORTED"]
    R1 --> R2["EnumSystemLocalesA<br/>payload 作为回调指针"]
    R2 --> R3["系统逐 locale 回调 payload 地址"]
    R3 --> R4["跳板首次：置位 → jmp 载荷"]
    R3 --> R6["跳板后续：直接 ret"]
    R4 --> R5["calc.bin 执行"]
    R5 --> S
    R6 --> S["返回停靠 jmp $<br/>即 park 地址"]

    S --> T{"wait_park 2500ms"}
    T -- 命中 park --> U["restore 原上下文<br/>线程恢复原职"]
    T -- 超时 --> V["线程归载荷占用<br/>不恢复，避免拽停载荷"]
```

当前载荷 `calc.bin` 会自行结束，正常情况下走 `restore` 分支。

### 2.1 阶段 0：编译期

载荷在编译期完成全部形态变换，运行时只做还原。

```
原始载荷
  → SGN 多态编码（每轮换解码 stub）
  → ChaCha20 / AES-256-CBC 加密（密钥、nonce 每次构建随机）
  → 编码（uuid / uuid_pool / hex / raw）
  → 以字符串常量写入 OUT_DIR/config.rs
```

同时生成：

- **应用清单**：`requestedExecutionLevel` 由 `require_admin` 决定，`uiAccess` 固定为 `false`（否则要求签名）。
- **版本资源**：伪装成目标程序自身的描述，配合进程名与父进程伪造形成一致的外观。
- **`HASH_SALT`**：每次 `build.rs` 执行随机生成的 u32，参与 API 名哈希。

`config.ini` 只在这一步被读取，产物中是常量，运行时没有任何配置文件 I/O。

### 2.2 阶段 1：运行时引导

```
环境检测（反调试 → 反沙箱，命中即静默 exit(0)）
→ 可选 ETW 屏蔽
→ inject::run()
```

环境检测放在最前，避免与被注入目标发生任何交互后才被判定。

### 2.3 阶段 2：取得目标进程

`inject_mode` 决定来源：

- `spawn`：`CreateProcessW` 带 `CREATE_SUSPENDED`。主线程停在入口，目标自身初始化（窗口、消息泵、DLL 依赖加载）一行未执行。载荷此时接管执行流，目标进程不会出现界面，也不存在"注入打断了初始化"的竞态。
- `attach`：`CreateToolhelp32Snapshot` 枚举，按 `attach_pick` 选择已运行实例。此时目标已完整初始化，只能等其窗口建立后再注入。
- `auto`：优先 `attach`，无实例则退回 `spawn`。

随后 `OpenProcess(PROCESS_ALL_ACCESS)` 取得句柄。

### 2.4 阶段 3：gadget 扫描

在目标可执行内存中定位四类地址：

- **`ret`**：字节 `0xC3`。
- **停靠点**：`EB FE` 或 `E9 FB FF FF FF`。注意不能匹配 `E9 00 00 00 00`，那是跳到下一条指令，不是自循环。
- **参数出栈 gadget**：`pop rcx / pop rdx / pop r8 / pop r9` 及其后连续若干 `pop`，末尾必须接 `C3`。记录额外 `pop` 数量 `extra`，链中逐项补占位值。

扫描策略是两轮：先只扫 `MEM_IMAGE`（已加载模块），找不到再扫全部可执行区。原因很实际——`MEM_PRIVATE` 里可能残留上一次注入的载荷，`ret` 或 `pop` 会被扫到载荷内部，静态偏移在两次运行间不稳定。

### 2.5 阶段 4：选择被劫持线程

- 挂起模式：直接使用创建进程返回的主线程句柄，它从未执行过目标代码，是最干净的执行体。
- 非挂起模式：枚举线程后，**避开持有顶层窗口的线程**（`EnumWindows` + `GetWindowThreadProcessId`）。劫持窗口线程会让消息泵停止响应，任务管理器直接显示"未响应"，这是最容易暴露的现象。
- 候选线程逐个用真实地址的 `GetCurrentThreadId` 做一次完整远程调用探测，能按时停靠的才可用。

探测函数地址必须运行时解析：MSVC 下 `GetCurrentThreadId as usize` 是 kernel32 内真实地址，MinGW 下拿到的是本程序 IAT 的 thunk，写进目标 `RIP` 会立即崩溃。

### 2.6 阶段 5：写入载荷

两种方式，由 `write_method` 选择。

**`section`（默认）**

```
NtCreateSection(PAGE_EXECUTE_READWRITE, SEC_COMMIT)
  → NtMapViewOfSection 到本进程（PAGE_READWRITE，仅用于 memcpy）
  → memcpy 载荷（本地拷贝，不跨进程）
  → NtMapViewOfSection 到目标进程（PAGE_EXECUTE_READWRITE）
  → 撤销本地视图
```

内核侧只有两三次内存映射事件，没有 `NtWriteVirtualMemory` 记录。目标进程的映射视图是独立引用，loader 关闭节句柄后依然有效。也不需要线程劫持参与写入，避免"写内存"和"改上下文"两类操作叠在同一线程上。

访问权限使用 `SECTION_MAP_READ|WRITE|EXECUTE` 而非 `SECTION_ALL_ACCESS`：后者包含 `STANDARD_RIGHTS_REQUIRED`，匿名 section 自映射会 `ACCESS_DENIED`。创建保护必须是 `PAGE_EXECUTE_READWRITE`，因为映射时的保护不能强于创建保护。

**`rtlfill`**：逐字节远程调用 `RtlFillMemory`。能绕开 `WriteProcessMemory` 的 API 钩子，但每字节一次远程调用，几百次 `NtWriteVirtualMemory` 的内核事件本身就是特征，时序也更容易卡死。保留仅作对照。

### 2.7 阶段 6：触发

**`callback` 方式**

劫持线程去调用 `EnumSystemLocalesA(payload, LCID_SUPPORTED)`，载荷地址作为回调函数指针传入。系统用自己的 `call` 调用载荷，栈顶是 kernel32 内的合法返回地址，回溯形态自然。

这里有一个必须处理的问题：`EnumSystemLocalesA` 会对每个支持的 locale 反复调用同一指针（本机约 200 次）。常驻型载荷不会返回，第一次调用就吃掉线程；后来的调用再进入时已经踩在载荷中间，目标进程整体卡死。

解法是在载荷前拼接 **24 字节一次性跳板**（`section.rs::build_once_thunk`）：

```
+0   cmp  byte [rip+flag], 0
+7   jne  +9          → 已执行过，直接 ret
+9   mov  byte [rip+flag], 1
+16  jmp  +6          → 首次跳进载荷
+18  ret
+20  flag = 0
+24  载荷
```

跳板全部使用 RIP 相对寻址，可以在 loader 本地拼好整块映射，**不需要映射到目标后再跨进程回填**——否则就破坏了 section 方式"无跨进程写内存"的性质。

**`hijack` 方式**

直接把 `RIP` 指向载荷。简单，但栈顶会留下 `jmp $` 停靠地址，回溯不自然。

### 2.8 阶段 7：上下文劫持

```
SuspendThread
  → GetThreadContext（一致快照）
  → 在目标栈 [rsp-0x100, 16 字节对齐) 处写入伪造 ROP 栈
  → SetThreadContext：RIP = ret gadget，RSP = 伪造栈顶
  → ResumeThread
```

伪造栈布局（`S` 为栈顶）：

```
RIP = 裸 ret                  ; 弹出 [S] 到 RIP
S+0   pop rcx gadget
S+1   参数 0
S+2   pop rdx gadget
S+3   参数 1
S+4   pop r8 gadget
S+5   参数 2
S+6   pop r9 gadget
S+7   参数 3（extra 个占位值穿插其中）
S+8   function                ; 目标函数
S+9   park（jmp $）           ; 函数返回后停靠
S+10  x64 影子空间（4 槽）
S+14  frame1 / frame2         ; 堆栈欺骗数据
```

三个不明显的约束：

1. **参数必须从栈上加载，不能改寄存器传递。** 被挂起的线程恢复执行时，内核会重载 `RCX/RDX/R8/R9`，`SetThreadContext` 写入的寄存器值被覆盖，只有 `RIP` 和 `RSP` 稳定生效。
2. **栈对齐。** 函数入口要求 `RSP % 16 == 8`。每执行一次 `ret`，`RSP` 增加 8，所以执行到 `stack[idx]` 时 `RSP = S + 8(idx+1)`；要让进入 `function` 时满足条件，`function` 的槽位下标必须为偶数。下标为奇数时在栈首补一个 `ret` 修正。
3. **停靠点是 `jmp $`。** 它让函数返回后停在原地而不是继续执行栈上的数据。

### 2.9 阶段 8：唤醒与收尾

`SetThreadContext` 对阻塞在 `NtWaitForSingleObject`/`GetMessage` 中的线程不会立刻生效，必须先让线程返回用户态：

- `PostThreadMessageW(tid, WM_NULL, 0, 0)`，最多 20 次。
- `wait_park` 轮询：每次 `SuspendThread → GetThreadContext → ResumeThread`，读到 `RIP == park` 说明载荷已返回。

收尾按结果分两种：

- 载荷返回 → `restore()` 写回原上下文，线程恢复原职。
- 载荷常驻 → 超时后**不**恢复。此时线程归载荷所有，强行 `restore` 会把正在运行的载荷从线程上拽下来。

挂起启动的目标还有一个细节：主线程的挂起计数是 1，`SuspendThread`/`ResumeThread` 配对不会清零它，需要在放行后循环 `ResumeThread` 直到返回 0，线程才真正开始执行。

---

## 三、动态规避思路

前提：所有规避都是**减少可观测面**，不是"隐身"。能不能过检测取决于具体产品和版本，下面每一项都附上它的局限。

### 3.1 敏感 API 全部运行时解析

**问题**：`SetThreadContext`、`NtCreateSection`、`NtMapViewOfSection` 写进导入表，静态扫描一眼定性为注入器。

**做法**：

```
gs:[0x60] 取 PEB
→ PEB->Ldr->InLoadOrderModuleList 遍历，按模块名哈希取 DllBase
→ 手工解析 PE：e_lfanew → OptionalHeader → DataDirectory[0]（偏移 0x70）
→ 遍历 AddressOfNames / AddressOfNameOrdinals / AddressOfFunctions
→ 按函数名哈希匹配
```

48 个函数由 `dynapi.rs` 用 `OnceLock` 缓存，解析失败返回空操作桩，调用方不会 panic。

几个细节：

- `DataDirectory[0]` 在 PE32+ 的偏移是 `0x70`，不是 `0x88`（`0x88` 是 Security 目录）。取错会把证书目录当导出表解析，拿到的函数地址全是垃圾。
- 需要处理**转发导出**：按 PE 规范，`AddressOfFunctions` 中的 RVA 若落在导出目录自身范围内，该位置是 `"DLL.FuncName"` 字符串而非代码。直接当函数地址调用必崩。遇到时按 `.` 切分，递归解析目标模块。
- 解析失败时判定为"可用性未知"，而不是"未检测到"。反调试、反沙箱的判定都先查 `resolve()` 是否成功，否则桩函数返回的结构体会被误判为沙箱特征（例如 `GetSystemInfo` 返回全 0，`number_of_processors == 0` 被当成单核沙箱直接退出）。

### 3.2 函数名不进二进制

**问题**：运行时解析需要通过字符串查找，`"SetThreadContext"` 这类字面量会留在 `.rdata`。

**做法**：函数名在**编译期**由 `const fn` 折成 u32 常量（`hashes.rs` 的 `mh!`/`fh!` 宏），运行时只比较 u32。二进制里没有函数名，也没有任何解码过程。

为什么不用加密字符串 + 运行时解密：

- 静态特征。密文块加解密循环在行为分析里是典型的加壳特征，反而更容易被通用启发式引擎盯上。
- 效果等价。编译期哈希同时消除了明文和"解密器"这两个观测面。

为什么用 FNV-1a（`xor` + `mul`）而不是 ror13（`ror` + `add`）：ror13 是 shellcode loader 的经典指纹，`ror 13` 的字节序列本身可被静态匹配。哈希初始值混入每次构建随机生成的 `HASH_SALT`，同一份源码两次编译的常量不同，固定签名对不上。

### 3.3 反调试

五路检测，任一命中 `exit(0)`：

| 检测 | 位置 |
| --- | --- |
| `PEB.BeingDebugged` | `PEB+0x02` |
| `PEB.NtGlobalFlag` | `PEB+0xBC`，`& 0x70 != 0` |
| `CheckRemoteDebuggerPresent` | 远程调试器 |
| `ProcessDebugPort` | `NtQueryInformationProcess` 第 7 类，非 0 即被调试 |
| 当前线程调试寄存器 | `DR0..DR3` 任一非 0 |

硬件断点检查同时限制了 ETW 屏蔽的使用场景：两者都要占调试寄存器，`etw_patch` 打开时这条检测需要相应调整。

### 3.4 反沙箱

按"资源不足、环境不真实、分析工具在场"三类取证：

- **资源**：处理器数 < 2、物理内存 < 2GB。
- **时间**：开机时长 < 10 分钟（沙箱通常是干净启动的新实例）。
- **身份**：用户名命中 `sandbox`、`cuckoo`、`wdagutilityaccount`、`admin` 等常见沙箱/测试账户。
- **模块**：已加载模块中出现 `sbiedll.dll`、`snxhk.dll`、`SxIn.dll`、`vmcheck.dll`、`wpespy.dll` 等沙箱/分析/杀软组件。

每一类都先确认对应 API 解析成功再判定，理由同上。

### 3.5 父进程伪造

`UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS)` 让新进程的父进程显示为指定进程，掩盖"由 loader 拉起"的关系。

实现中有三个容易踩的点：

- **属性列表缓冲区必须 8 字节对齐。** `STARTUPINFOEXW` 内含指针字段，`Vec<u8>` 分配不对齐时 `CreateProcessW` 读到错位的 `lpAttributeList`，直接报 `ERROR_INVALID_HANDLE(6)`。用 `Vec<u64>` 分配。
- **父进程句柄的生命周期。** 属性列表中存的是句柄值，必须在 `CreateProcessW` 返回之后才能关闭。
- **没有属性列表时 `cb` 要按普通 `STARTUPINFO` 的 104 上报**，而不是 `STARTUPINFOEXW` 的 112，否则 `CreateProcessW` 认为结构与 `cb` 不符而失败。

**令牌降权问题**：伪造父进程后，子进程使用的是**被伪造父进程的令牌**。以管理员运行时伪造 `explorer.exe`（完整性 Medium），子进程会被降为中完整性。因此启动前比较两者令牌的完整性级别（`OpenProcessToken` + `GetTokenInformation(TokenIntegrityLevel)` + SID 子授权），父进程低于自身时跳过伪造，让子进程继承自身令牌。

伪造流程上任何一步失败——打开父进程、初始化属性列表、更新属性、带属性的 `CreateProcessW`——都回退到不带属性重试一次，保证目标一定被拉起，而不是静默失败。

### 3.6 堆栈欺骗

`SetThreadContext` 后的栈顶是伪造的 ROP 栈，回溯时上面的帧不可信。`stack.rs` 从 `BaseThreadInitThunk` 和 `RtlUserThreadStart` 的入口扫描 `FF 15`（间接调用）/`E8`（直接调用），取其后的地址作为"真实存在于合法模块代码段"的返回地址，作为数据铺在影子空间之后。

这些帧只被 `pop` gadget 当作数据吃掉，不会执行。这是简化实现，不等于完整的调用栈伪造——真正的解决需要构造完整的 unwind 信息。

### 3.7 ETW 用户态屏蔽

不用"改写 `NtTraceEvent` 头部"的原因：`NtTraceEvent` 是 syscall stub，`EtwEventWrite` 内部直接内联 `mov eax, SSN; syscall`，根本不经过它，改了不生效；且改写 `.text` 会被完整性校验发现。

做法：

1. 分别解析 `EtwEventWrite`、`EtwEventWriteFull`、`EtwEventWriteString`、`EtwEventWriteEx` 的真实入口。
2. 填入 `DR0..DR3`，`DR7` 中只为实际用到的槽打开 `L0..L3`，其余 RW/LEN 配置位清零。
3. 命中时 CPU 抛出 `EXCEPTION_SINGLE_STEP`，VEH 中伪造返回：`RIP = [RSP]`、`RSP += 8`、`RAX = 0`。
4. 读 `[RSP]` 前校验栈指针位于用户空间，返回地址非零且不在栈区，避免二次异常。

局限：

- 硬件断点是**线程级**的，只覆盖调用过 `enable()` 的线程。
- 四个调试寄存器全部占满，与调试器冲突，也与反调试里的寄存器检查互相影响。
- 只影响用户态 ETW。ETW-TI 事件由内核直接产生，用户态无法拦截。

### 3.8 其他观测面

- **导入表**：除 CRT 与 Rust 标准库静态导入的少量符号外，无注入相关函数。`dynamic_api` 配置项已失效，所有敏感调用固定走运行时解析。
- **日志**：`log!`/`diag!` 在未启用 `debug-log` feature 时展开为空，参数不求值，字符串不进入二进制。错误返回值同样改为短代码。
- **资源**：版本资源伪装为目标程序的描述，与 `ppid_parent`、进程名一致。
- **无文件 I/O**：配置在编译期固化，载荷内嵌，运行时不解密到磁盘。

---

## 四、编译期配置

`build.rs` 读取 `config.ini` 生成 `OUT_DIR/config.rs`，改完重新编译生效。

| 配置项 | 作用 |
| --- | --- |
| `target` | 注入目标可执行文件名 |
| `inject_mode` | `spawn` / `attach` / `auto` |
| `attach_pick` | `first` / `newest` / `oldest` |
| `trigger_method` | `hijack` / `callback` |
| `write_method` | `rtlfill` / `section` |
| `payload` | 原始载荷路径 |
| `payload_sgn` / `payload_sgn_rounds` | SGN 开关与轮数 |
| `payload_cipher` | `chacha20` / `aes256` |
| `payload_encoding` | `uuid` / `uuid_pool` / `hex` / `raw` |
| `payload_random_key` | 每次构建随机密钥 |
| `anti_debug` / `anti_sandbox` | 环境检测 |
| `ppid_spoof` / `ppid_parent` | 父进程伪造 |
| `stack_spoof` | 堆栈欺骗 |
| `etw_patch` | ETW 屏蔽 |
| `require_admin` | 应用清单执行级别 |

`uuid_pool` 把载荷 UUID 分散到多个封装函数中（每组 1~3 个，组数随载荷长度自动计算），噪声项取自 `guid_pool.txt` 中 175 个真实 Windows 系统 GUID。相比连续 UUID 数组，等间距连续段显著缩短。

---

## 五、构建

MSVC（静态链接 CRT，产物不依赖 VC 运行库）：

```
cargo build --release
```

`.cargo/config.toml` 已启用 `+crt-static`。

GNU：

```
cargo build --release --target x86_64-pc-windows-gnu
```

`build.rs` 自动适配 `rc.exe` 与 `windres`（MinGW 下需 `--preprocessor=cat`）。

调试日志编译期关闭，需要时：

```
cargo build --release --features debug-log
```

运行时设 `PPR_DEBUG=1` / `PPR_TRACE=1`，日志写入 `%TEMP%`。

---

## 六、目录结构

```
build.rs            配置解析、载荷变换、资源生成、HASH_SALT
config.ini          编译期配置
guid_pool.txt       uuid_pool 的 GUID 池
src/main.rs         入口、环境检测、ETW 初始化
src/config.rs       生成的配置常量
src/api.rs          PEB 遍历、导出表解析、FNV 哈希
src/hashes.rs       编译期哈希宏 mh!/fh!
src/dynapi.rs       48 个敏感 API 的运行时解析与缓存
src/sys.rs          FFI 声明与结构体
src/payload.rs      载荷解码与解密
src/anti_debug.rs   反调试
src/anti_sandbox.rs 反沙箱
src/ppid.rs         进程启动、父进程伪造、令牌完整性
src/gadget.rs       gadget 扫描
src/hijack.rs       线程枚举、上下文劫持、远程调用、停靠轮询
src/section.rs      section 映射与一次性跳板
src/stack.rs        堆栈欺骗数据
src/etw.rs          ETW 屏蔽（硬件断点 + VEH）
src/inject.rs       加载主流程
src/logging.rs      编译期门控的日志宏
shell/              MessageBoxA 演示载荷（C 源码）
```

---

## 七、局限

- **x64 专用。** ROP 链、上下文结构、PEB 偏移均按 x64 编写。
- **依赖可唤醒线程。** 纯服务类进程若无可用线程，无法完成触发。
- **`callback` 依赖 `EnumSystemLocalesA` 行为。** 常驻型载荷应使用一次性跳板或改用 `hijack`；`rtlfill` 方式无跳板，载荷必须能返回。
- **堆栈欺骗是简化实现。** 只伪造了栈数据，未构造完整 unwind 信息。
- **ETW 屏蔽仅覆盖调用过 `enable()` 的线程，且只影响用户态。**
- **未覆盖的观测面**：内核 ETW-TI、`PsSetCreateThreadNotifyRoutine` 类回调、内存扫描（载荷解密后的节映射仍在目标进程内可读）、ETW 之外的 ELAM/AV 过滤驱动。
- 本文不承诺任何杀软引擎的检测结果，相关判定随样本、引擎版本和时间变化。
