// MessageBoxA 弹窗 shellcode（C 实现，位置无关）
//
// 编译后从 .text 抓取原始字节即可当 shellcode 用。
// 约定：
//   - 不依赖 CRT / 全局数据 / 导入表
//   - API 通过 PEB -> kernel32 导出表按 ror13 哈希解析
//   - 字符串全部是栈上的局部数组，不产生 .rdata 和重定位
//
// 构建见同目录 build.bat / 命令：
//   gcc -O2 -fPIC -fno-stack-protector -fno-asynchronous-unwind-tables \
//       -fno-ident -nostdlib -ffreestanding -c msgbox.c -o msgbox.o
//   objcopy -O binary -j .text msgbox.o msgbox_c.bin

typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

static inline u64 rd64(u64 a) { return *(volatile u64 *)a; }
static inline u32 rd32(u64 a) { return *(volatile u32 *)a; }
static inline u16 rd16(u64 a) { return *(volatile u16 *)a; }

typedef void *(*fn_LoadLibraryA)(const char *);
typedef void *(*fn_GetProcAddress)(void *, const char *);
typedef int (*fn_MessageBoxA)(void *, const char *, const char *, u32);

__attribute__((noinline, used)) int shell_entry(void) {
    // PEB -> Ldr -> InMemoryOrderModuleList -> 第 3 项 kernel32
    u64 peb;
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));

    u64 ldr = rd64(peb + 0x18);
    u64 list = rd64(ldr + 0x20);
    u64 e = rd64(list); // 1: exe
    e = rd64(e);        // 2: ntdll
    e = rd64(e);        // 3: kernel32
    u64 k32 = rd64(e + 0x20);

    // 导出表
    u64 nt = k32 + rd32(k32 + 0x3C);
    u64 exp = k32 + rd32(nt + 0x88);
    u32 nnames = rd32(exp + 0x18);
    u64 names = k32 + rd32(exp + 0x20);
    u64 funcs = k32 + rd32(exp + 0x1C);
    u64 ords = k32 + rd32(exp + 0x24);

    fn_LoadLibraryA pLL = 0;
    fn_GetProcAddress pGP = 0;

    for (u32 i = 0; i < nnames; i++) {
        const char *p = (const char *)(k32 + rd32(names + (u64)i * 4));
        u32 h = 0;
        for (;;) {
            u8 c = (u8)*p++;
            if (!c) break;
            h = (h >> 13) | (h << 19);
            h += c;
        }
        if (h == 0xec0e4e8eu) { // "LoadLibraryA"
            u32 o = rd16(ords + (u64)i * 2);
            pLL = (fn_LoadLibraryA)(k32 + rd32(funcs + (u64)o * 4));
        } else if (h == 0x7c0dfcaau) { // "GetProcAddress"
            u32 o = rd16(ords + (u64)i * 2);
            pGP = (fn_GetProcAddress)(k32 + rd32(funcs + (u64)o * 4));
        }
    }
    if (!pLL || !pGP) return 1;

    char dll[] = {'u', 's', 'e', 'r', '3', '2', '.', 'd', 'l', 'l', 0};
    char sym[] = {'M', 'e', 's', 's', 'a', 'g', 'e', 'B', 'o', 'x', 'A', 0};
    char txt[] = {'H', 'e', 'l', 'l', 'o', ' ', 'f', 'r', 'o', 'm', ' ',
                  'C', ' ', 's', 'h', 'e', 'l', 'l', 'c', 'o', 'd', 'e', 0};
    char cap[] = {'P', 'P', 'R', 0};

    void *h = pLL(dll);
    fn_MessageBoxA mb = (fn_MessageBoxA)pGP(h, sym);
    if (mb) mb(0, txt, cap, 0);
    return 0;
}
