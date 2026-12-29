#!/usr/bin/env python3
"""
elfhard_unpack.py - unpack an ELFHARD-protected Android AArch64 ELF.

The packer (marker "ELFHARD!", metadata "elfhard-meta-iv1") keeps a small
obfuscated loader in a second embedded ELF and an encrypted metadata blob.
We emulate the loader until it first jumps into the original program's
address space, dump the restored image, and rebuild a normal ELF.

Requires: python3, unicorn-engine (pip install unicorn)
"""
import argparse
import os
import struct
import sys

from unicorn import (Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE,
                     UC_HOOK_INTR, UcError)
from unicorn.arm64_const import (
    UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
    UC_ARM64_REG_X8, UC_ARM64_REG_X30, UC_ARM64_REG_PC,
)

STACK = 0x20000000
STACK_SIZE = 0x200000
LOW_LIMIT = 0x400000        # loader lives at >= 0x400000
ELF_MAGIC = b'\x7fELF'


def align_down(v, a=0x1000):
    return v & ~(a - 1)


def align_up(v, a=0x1000):
    return (v + a - 1) & ~(a - 1)


class PackedELF:
    def __init__(self, data):
        self.data = data
        if data[:4] != ELF_MAGIC or data[4] != 2:
            raise ValueError('not an ELF64 file')
        self.e_entry = struct.unpack_from('<Q', data, 0x18)[0]
        self.e_phoff = struct.unpack_from('<Q', data, 0x20)[0]
        self.e_phentsize = struct.unpack_from('<H', data, 0x36)[0]
        self.e_phnum = struct.unpack_from('<H', data, 0x38)[0]
        self.phdrs = []
        for i in range(self.e_phnum):
            off = self.e_phoff + i * self.e_phentsize
            p_type, p_flags = struct.unpack_from('<II', data, off)
            p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
                struct.unpack_from('<QQQQQQ', data, off + 8)
            self.phdrs.append(dict(index=i, type=p_type, flags=p_flags,
                                   offset=p_offset, vaddr=p_vaddr,
                                   paddr=p_paddr, filesz=p_filesz,
                                   memsz=p_memsz, align=p_align,
                                   phoff=off))
        self.loads = [p for p in self.phdrs if p['type'] == 1]

    def dynamic(self, mem):
        dyn = next((p for p in self.phdrs if p['type'] == 2), None)
        if not dyn:
            return {}
        out = {}
        base = dyn['vaddr']
        for off in range(base, base + dyn['filesz'], 16):
            tag, val = struct.unpack('<QQ', bytes(mem[off:off + 16]))
            out[tag] = val
            if tag == 0:
                break
        return out


class Emulator:
    def __init__(self, pe):
        self.pe = pe
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.entry_hit = None
        pages = set()
        for p in pe.loads:
            for a in range(align_down(p['vaddr']),
                           align_up(p['vaddr'] + p['memsz']), 0x1000):
                pages.add(a)
        for a in range(STACK, STACK + STACK_SIZE, 0x1000):
            pages.add(a)
        pages = sorted(pages)
        start = prev = pages[0]
        for a in pages[1:] + [None]:
            if a is None or a != prev + 0x1000:
                self.uc.mem_map(start, prev + 0x1000 - start)
                if a is not None:
                    start = a
            if a is not None:
                prev = a
        for p in pe.loads:
            if p['filesz']:
                self.uc.mem_write(p['vaddr'],
                                  pe.data[p['offset']:p['offset'] + p['filesz']])
        self.uc.mem_write(STACK + STACK_SIZE - 0x1000,
                          struct.pack('<Q', 0) + b'\0')
        self.uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x1000)
        self.uc.reg_write(UC_ARM64_REG_X0, 1)
        self.uc.reg_write(UC_ARM64_REG_X1, STACK + STACK_SIZE - 0x1000 - 0x200)
        self.uc.reg_write(UC_ARM64_REG_X2, 0)
        self.uc.hook_add(UC_HOOK_CODE, self._hook_low,
                         begin=0, end=LOW_LIMIT - 1)
        self.uc.hook_add(UC_HOOK_INTR, self._hook_intr)
        self._mmap_next = 0x50000000
        self.syscalls = []

    def _hook_low(self, uc, address, size, user):
        if self.entry_hit is None:
            self.entry_hit = address
            uc.emu_stop()

    def _hook_intr(self, uc, intno, user):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        nr = uc.reg_read(UC_ARM64_REG_X8)
        args = [uc.reg_read(UC_ARM64_REG_X0 + i) for i in range(6)]
        self.syscalls.append((nr, args, pc))
        if nr in (226, 233, 215):            # mprotect, madvise, munmap
            self._ret(0)
        elif nr == 222:                       # mmap
            addr = args[0] or self._mmap_next
            length = align_up(args[1] or 0x1000)
            try:
                uc.mem_map(align_down(addr), length)
            except UcError:
                pass
            if not args[0]:
                self._mmap_next = align_down(addr) + length + 0x1000
            self._ret(addr)
        else:
            raise RuntimeError('unsupported syscall %d at pc=%#x' % (nr, pc))

    def _ret(self, value):
        self.uc.reg_write(UC_ARM64_REG_X0, value & 0xffffffffffffffff)

    def run(self, max_insn=2_000_000_000):
        self.uc.emu_start(self.pe.e_entry, 0, count=max_insn)
        if self.entry_hit is None:
            raise RuntimeError('loader did not reach original image')
        return self.entry_hit

    def read(self, addr, size):
        return bytes(self.uc.mem_read(addr, size))

    def write(self, addr, blob):
        self.uc.mem_write(addr, blob)


def rebuild(pe, emu):
    # Find the metadata LOAD: its header at +0x28 is the ELFHARD magic.
    meta_vaddr = None
    for p in pe.loads:
        if p['vaddr'] < LOW_LIMIT:
            continue
        try:
            probe = emu.read(p['vaddr'] + 0x28, 8)
        except UcError:
            continue
        if probe == b'ELFHARD!':
            meta_vaddr = p['vaddr']
            break
    if meta_vaddr is None:
        raise RuntimeError('ELFHARD metadata segment not found')
    hdr = emu.read(meta_vaddr, 0x74)
    entry = struct.unpack_from('<Q', hdr, 0x48)[0]
    init_array = struct.unpack_from('<Q', hdr, 0x64)[0]
    init_count = struct.unpack_from('<I', hdr, 0x6c)[0]

    low_loads = [p for p in pe.loads if p['vaddr'] < LOW_LIMIT]
    end = max(p['vaddr'] + p['memsz'] for p in low_loads)
    out = bytearray(end)
    for i, p in enumerate(low_loads):
        blob = emu.read(p['vaddr'], p['memsz'])
        out[p['vaddr']:p['vaddr'] + len(blob)] = blob

    # rebuild program headers
    for p in pe.phdrs:
        o = p['phoff']
        if p['type'] == 1 and p['vaddr'] < LOW_LIMIT:
            is_first = (p['vaddr'] == 0)
            struct.pack_into('<I', out, o, 1)
            struct.pack_into('<I', out, o + 4, 5 if is_first else 6)
            struct.pack_into('<QQQQQ', out, o + 8,
                             0 if is_first else p['vaddr'], p['vaddr'], 0,
                             p['memsz'], p['memsz'])
        elif p['type'] == 1:
            out[o:o + 56] = b'\0' * 56
        elif p['type'] == 2:
            struct.pack_into('<QQQQQ', out, o + 8,
                             p['vaddr'], p['vaddr'], 0, p['filesz'], p['memsz'])

    struct.pack_into('<Q', out, 0x18, entry)

    # point DT_INIT_ARRAY / DT_INIT_ARRAYSZ at the recovered table
    dyn = next((p for p in pe.phdrs if p['type'] == 2), None)
    if dyn and init_array:
        for off in range(dyn['vaddr'], dyn['vaddr'] + dyn['filesz'], 16):
            tag, val = struct.unpack_from('<QQ', out, off)
            if tag == 0:
                break
            if tag == 0x19:      # DT_INIT_ARRAY
                struct.pack_into('<QQ', out, off, tag, init_array)
            elif tag == 0x1b:    # DT_INIT_ARRAYSZ
                struct.pack_into('<QQ', out, off, tag, init_count * 8)

    return bytes(out), dict(entry=entry, init_array=init_array,
                            init_count=init_count,
                            first_low_exec=emu.entry_hit,
                            metadata=meta_vaddr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('input', help='ELFHARD-protected ELF (.rc)')
    ap.add_argument('-o', '--output', required=True, help='output ELF path')
    ap.add_argument('--dump-memory', help='also write raw low image here')
    args = ap.parse_args()

    data = open(args.input, 'rb').read()
    pe = PackedELF(data)
    emu = Emulator(pe)
    emu.run()
    out, info = rebuild(pe, emu)
    with open(args.output, 'wb') as f:
        f.write(out)
    os.chmod(args.output, 0o755)
    if args.dump_memory:
        open(args.dump_memory, 'wb').write(out)
    print('unpacked %s -> %s (%d bytes)' % (args.input, args.output, len(out)))
    print('  first low exec : %#x' % info['first_low_exec'])
    print('  entry          : %#x' % info['entry'])
    print('  init_array     : %#x (%d entries)' %
          (info['init_array'], info['init_count']))
    print('  syscalls       : %d' % len(emu.syscalls))


if __name__ == '__main__':
    sys.exit(main())
