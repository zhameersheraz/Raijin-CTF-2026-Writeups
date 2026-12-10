---
title: "Pandora"
ctf: "RAIJIN CTF 2026"
category: "Pwn"
difficulty: "Hard"
points: "500"
author: "Zeraxis (player zshrc)"
challenge_author: "kuroshiro"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/pandora"
---

# Pandora

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/pandora) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

A custom slab allocator with a menu: Allocate, Edit, View, Free, Reap and Quit. The slab is a four megabyte mapping with its own header, its own class table and its own free lists, and the binary keeps a function pointer in the slab header that Quit calls. The flag in the container is XORed with a random key that lives in the same slab, so the program decrypts it for you, but only through the function pointer you control.

Original challenge description:

> you know what they say about hope. They say it's the last thing in the box. We left the lid off for you. Come take a look. We promise there's nothing nasty in there, just a little allocator that really, really wants to help.

`Author: kuroshiro`

**What was provided:** The `pandora` binary, an x86-64 PIE with a custom slab allocator, plus the instance on port 10388.

## Initial Analysis

The hints that pointed the way:

- Read the Free path carefully. What does it do to the slot table, and what does it do to the chunk?

- Where does the free list keep its next pointer? It is not in the chunk header.

- The only pointer into the binary image that lives in the slab is the one in the slab header. View prints it for you.

The menu is small and the output is explicit, so the allocator could be mapped empirically before a single instruction was read: allocate, view and reap the class table to get the chunk layout, then read the disassembly of Free to see what it forgets to clear.

## Methodology

I ran the binary locally, mapped the menu, then mapped the slab: the header, the class table, the four bins and the chunk headers. Reading the Free path showed that it never clears the slot table and that the free list link lives inside the chunk payload, which turns into a use after free and then into free list poisoning. From there the chain is leak, poison, fake chunk, leak the PIE base, overwrite the function pointer in the slab header, and quit.

- A slab allocator carves one big mapping into size classes and hands out chunks from a per class free list. The free list is usually a linked list, and the link has to live somewhere.

- A use after free is a chunk that the allocator thinks is free but the program still holds a pointer to. If the free list link is inside the chunk payload, then writing to that chunk is writing to the list.

- Free list poisoning is writing a chosen pointer into a freed chunk's link, so the next allocation from that class returns the address you chose instead of a real chunk.

- The allocator then writes its own metadata into the fake chunk, and a View on it reads from it, so a fake chunk becomes an arbitrary read followed by an arbitrary write.

- A PIE binary moves, but the pointer it keeps in the slab is an address in the image. Reading it is an information leak, and subtracting the known offset gives the base.

- A seccomp filter that only allows read, write, close, exit, mmap and friends will kill the process with SIGSYS on anything else. The exploit here stays inside that list.

## Exploitation / Solution

### Step 1: Run it and map the menu

The binary is a x86-64 PIE, dynamically linked, and it runs under WSL2 with the bundled loader. The menu is Allocate, Edit, View, Free, Reap and Quit. Read writes exactly the requested number of raw bytes with read(2), with no newline handling, and the menu block itself is printed with fwrite. Reap only prints class statistics, it does not recycle anything, and Quit reads the slab pointer from a global, then reads the function pointer at slab plus 0x18, and calls it with 1.

```console
(zham㉿kali)-[/media/sf_downloads]
$ wsl -d Ubuntu -- bash -lc 'cd a_out && ./ld-linux-x86-64.so.2 --library-path . ./pandora'

  [1] Allocate   [2] Edit   [3] View
  [4] Free       [5] Reap   [6] Quit
  > 
$ python3 elfdump.py
0x1140 main   0x15d0 reap   0x1718 free   0x17c0 view
0x1a30 edit   0x1b30 quit   0x1b58 alloc  0x1f00 decrypt_flag
0x1f70 stub   0x1fb0 SIGSYS handler  0x2170 print_flag
```

### Step 2: The slab layout

The slab header starts with the magic PANDORA1, two self pointers, and then the one thing that matters: at offset 0x18 a function pointer, initially a stub that just returns PANDORA0. At 0x20 is the allocation counter, at 0x28 the eight byte XOR key that getrandom fills in, and at 0x1000 the class table, four entries of 0x38 bytes each. The class sizes are 0x40, 0x80, 0x100 and 0x400, each class with sixteen chunks in its own bin. The chunk header is sixteen bytes: a magic that is 0xcafebabe when allocated and 0xdeadbeef when free, the class index, the size, the allocation counter, and then the user data, whose first eight bytes double as the free list next pointer.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 layout.py
slab header
  +0x00  8  "PANDORA1"
  +0x08  8  self pointer
  +0x10  8  self pointer
  +0x18  8  FUNCTION POINTER, init base+0x1f70   <- the target
  +0x20  8  allocation counter
  +0x28  8  XOR key (getrandom)
  +0x1000 class table, 4 x 0x38: size, total(16), used, free_head
chunk header (16 bytes) then user data
  +0x00 u32 magic 0xcafebabe / 0xdeadbeef
  +0x04 u16 class index    +0x06 u16 size
  +0x08 u64 id             +0x10 u64 next  <-- aliases the user data
  +0x10      user data
```

### Step 3: The bug, in one paragraph

Free never clears the slot table. It reads the slot, pushes the chunk onto the class free list by writing 0xdeadbeef into the magic, writing the old head into the chunk's next pointer and putting the chunk at the head, decrements the used counter and prints magic. The slot still says used, and the slot still points at the chunk. So the freed chunk can still be edited, and editing it rewrites the free list link. The next two allocations of that class then hand out an address I chose, the allocator writes its metadata there, View on that slot reads from it and Edit on it writes to it, which is an arbitrary write at that address plus 0x10.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 drange.py 0x1718 0x17c0
0x1718  free(slot):
0x1765    if (!slot->used) return;              // slot table entry
0x178d    chunk->magic = 0xdeadbeef;
0x1796    chunk->next = class->free_head;        // link lives in USER DATA
0x17a0    class->free_head = chunk;
0x17a8    class->used--;
0x17b4    printf("magic ");                    // <-- slot->used NOT cleared
[!] the slot still points at the freed chunk: use after free
```

### Step 4: Leak the slab base

The free list is built head first, so the first allocation of a class returns chunk 15 and the free list then points at chunk 14. Allocating a class 3 chunk and viewing it shows a stale link in data0, which is chunk 14, and chunk 14 is at a fixed offset from the slab base. So the slab base is data0 minus 0xA8E0, and the slab base is the only thing I need to start the chain.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 exploit_slab.py -v
[*] allocate class 3 (0x400) -> slot 0 = chunk 15 (slab+0xAD50)
[*] view slot 0 -> data0 = stale free list link = chunk 14 (slab+0xA8E0)
[+] slab_base = data0 - 0xA8E0
```

### Step 5: Poison the free list

Free slot 0, which pushes chunk 15 back on the class 3 list while the slot stays used, then edit that slot with eight bytes, which writes the next pointer of chunk 15. The value I write is slab plus 8, the slab header itself. The next allocation of that class pops chunk 15 again and leaves slab plus 8 at the head of the list, and the allocation after that hands out slab plus 8 as if it were a chunk. The allocator writes 0xcafebabe there, which is harmless, because the slab header only checks the magic at offset 0.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 exploit_slab.py -v
[*] free slot 0      -> chunk 15 back on the class 3 list, slot stays used
[*] edit slot 0 len 8 -> chunk15->next = slab+0x08
[*] allocate 0x400    -> pops chunk 15 (slot 1), free_head = slab+0x08
[*] allocate 0x400    -> pops slab+0x08 as a chunk (slot 2)  <= fake chunk
[!] do not allocate class 3 again, it would overwrite base+0x1f70
```

### Step 6: Leak the PIE base from the fake chunk

View on the fake chunk prints data0, which is the eight bytes at slab plus 0x10. That is the slab's own second self pointer, so it is not the base yet. The next read is the one that matters: the allocator wrote the allocation counter at slab plus 0x10 and set the free head to the old value of slab plus 0x18, so reading the slot shows what was there before. The slab header keeps exactly one pointer into the binary image, the function pointer at slab plus 0x18, and its initial value is base plus 0x1f70. So the PIE base is data0 minus 0x1f70, and the real print_flag function is data0 plus 0x200.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 exploit_slab.py -v
[*] view slot 2 -> data0 = *(slab+0x18) = base+0x1f70
[+] PIE_base  = data0 - 0x1f70
[+] print_flag = data0 + 0x200 = base+0x2170
```

### Step 7: The single write that matters

Editing the fake chunk writes at slot chunk plus 0x10, and the fake chunk is at slab plus 8, so the write lands at slab plus 0x18, which is exactly the slab's function pointer. Eight little endian bytes at slab plus 0x18, the address of print_flag, and the program is done. Then menu choice 6, Quit, reads the slab pointer from the global, reads the function pointer from slab plus 0x18, calls it with 1, and print_flag writes the decrypted flag to file descriptor 1.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 exploit_slab.py -v
[*] edit slot 2 len 8 -> p64(PIE_base + 0x2170)   lands at slab+0x18
[*] menu choice 6 (Quit) -> rax = *(u64*)0x52f0 (slab), rax = *(u64*)(slab+0x18)
                            -> call rax(1)  -> print_flag writes to fd 1
RAIJIN{c2bb40cc-38c0-4c00-9f59-31b6087b410c}
```

### Step 8: The caveats that keep the chain alive

Three things would have killed the chain and all three are avoidable. The seccomp filter allows only read, write, close, exit, exit_group, rt_sigreturn, mmap, mprotect, munmap and brk, and its SIGSYS handler zeroes the key and the flag buffer before it exits, so nothing outside that list may be touched. Allocating a class 2 chunk twice crashes, because the class 2 and class 3 bins overlap and the second class 2 allocation pops a garbage pointer. And the key at slab plus 0x28 must stay intact, because the flag is still encrypted with it.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 alloc_map.py
[!] seccomp: read write close exit exit_group rt_sigreturn mmap mprotect munmap brk
    anything else -> SIGSYS -> handler zeroes slab+0x28 and the flag buffer
[!] class 2 bin (slab+0x6000) overlaps class 3 bin (slab+0x7000)
    the second class 2 allocation pops 0x4000400003deadbeef and segfaults
[+] the exploit only uses read and write, and never touches slab+0x28
```

## Flag

```
RAIJIN{c2bb40cc-38c0-4c00-9f59-31b6087b410c}
```

## Lessons Learned

- Always check that a free actually frees. A slot table that keeps its pointer turns Free into a use after free.

- Where the allocator stores its free list decides what a write primitive looks like. A link inside the payload is a link you can rewrite.

- A fake chunk is an arbitrary read and an arbitrary write at the same time, once the allocator starts treating your address as a chunk.

- The leak and the write usually come from the same object. The slab kept one pointer into the image and that pointer was the whole target.

- Read the seccomp filter before the exploit, not after. The SIGSYS handler wipes the key, so one wrong syscall erases the flag.

- **Alternative approaches:** The class 2 and class 3 bin overlap is a second bug in the same allocator, and it can be used for a write from one class into the other, but it crashes on the second class 2 allocation, so the free list route is the reliable one.

- The full exploit script is not reproduced here, the commands above are the path that produced the flag.

## References

- Python 3 with a prompt synchronised pipe driver, so every menu answer lands where it should

- A disassembly of the binary with the raw bytes, because the transcription in disasm.txt was wrong about the free list offset

- An ELF dumper for the class sizes, the menu jump table and the globals

- WSL2 to run the bundled loader and the binary locally for end to end testing

- The slab allocator design in the binary itself, including the class table at slab+0x1000

- glibc style chunk headers, here the magic 0xcafebabe and 0xdeadbeef

---
