# CineDummy offline compile probe

`cine_dummy_offline.c` checks three things without building a kernel
extension:

1. The local clang accepts the arm64 iOS 10.3 kernel-mode object flags.
2. The referenced external symbol names exist in the 14G60 kernelcache symbol
   table.
3. The relocatable output is an `MH_OBJECT` with no dylib or signature load
   commands.

Run it against your own SDK and decoded kernelcache:

```sh
python3 -I tools/check_cine_dummy_offline.py \
  --kernelcache inputs/kernelcache_decoded.bin \
  --sdk ~/sdk/iPhoneOS10.3.sdk
```

The tool compiles with:

```sh
clang -target arm64-apple-ios10.3 -isysroot "$SDK" -mkernel \
  -ffreestanding -fno-builtin -fno-exceptions -fno-rtti \
  -fno-stack-protector -fno-asynchronous-unwind-tables \
  -Wall -Wextra -Werror -c kext_stub/cine_dummy_offline.c \
  -o /tmp/CineDummyOffline.o
```

Output goes to `/tmp` only. The source has no IOKit headers, no constructor,
no MMIO/DMA access and no firmware path. It never links, signs, packages,
injects or loads anything. The result only shows that the symbol names resolve
by name; a real XNU header build, C++ ABI check and load test remain undone.
