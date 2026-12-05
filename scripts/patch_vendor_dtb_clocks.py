#!/usr/bin/env python3
"""Patch the stock X606F boot DTB so its infracfg_ao clock specifiers use
mainline clock indices.

The stock DTB (extracted from the vendor boot.img) describes infracfg_ao@10001000
with compatible "mediatek,infracfg_ao".  Mainline clk-mt6765 registers that
block with "mediatek,mt6765-infracfg" and, more importantly, uses a DIFFERENT
clock-index space: the vendor header numbers CLK_IFR_* with 8 extra clocks at
the front (TOPAXI_DISABLE, PMIC_* x4, SCP_CORE, SEJ, APXGPT) plus a few more
sprinkled in, so e.g. CLK_IFR_MSDC0 is 28 in vendor but 20 in mainline and
CLK_IFR_MSDC0_SRC is 76 vs 56.

Without this patch the msdc driver (and UART/I2C/etc) would enable the wrong
clock gates, so eMMC never probes.  We rewrite every `clocks` cell whose
phandle is the infracfg_ao provider, mapping the index vendor->mainline.

TOP (topckgen) and APMIXED index spaces are identical between vendor and
mainline, so only infracfg_ao needs remapping.

NOTE: this script is NOT idempotent -- running it twice will re-map already
converted indices.  It is meant to be run ONCE on the pristine vendor DTB;
the result is committed as board/x606f/vendor_boot_dtb.dtb.  The CI workflow
does NOT call this script.

Usage:
  python3 patch_vendor_dtb_clocks.py --dtb board/x606f/vendor_boot_dtb.dtb \
      [--inplace]
"""
import argparse
import json
import os
import struct

FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9


def u32(d, o):
    return struct.unpack_from(">I", d, o)[0]


def patch(path, mapping, inplace=False):
    d = bytearray(open(path, "rb").read())
    magic, total, off_dt, off_str, off_rsvd = struct.unpack_from(">5I", d, 0)
    assert magic == 0xD00DFEED, "not a DTB"

    def sname(off):
        e = d.index(b"\0", off_str + off)
        return d[off_str + off:e].decode("latin1")

    # First pass: find the phandle(s) of infracfg_ao nodes.
    o = off_dt
    stack = []
    infra_phandles = set()
    while True:
        tag = u32(d, o); o += 4
        if tag == FDT_END:
            break
        if tag == FDT_BEGIN_NODE:
            e = d.index(b"\0", o); name = d[o:e].decode("latin1")
            o = (e + 1 + 3) & ~3
            stack.append(name)
            continue
        if tag == FDT_END_NODE:
            stack.pop(); continue
        if tag == FDT_NOP:
            continue
        if tag == FDT_PROP:
            ln = u32(d, o); noff = u32(d, o + 4); o += 8
            val = d[o:o + ln]
            name = sname(noff)
            full = "/".join(stack)
            if ("infracfg_ao" in full or "infracfg@" in full) and name == "phandle" and ln >= 4:
                infra_phandles.add(u32(val, 0))
            o = (o + ln + 3) & ~3
            continue
        raise RuntimeError(f"bad tag {tag} at {o}")

    print("infracfg_ao phandles:", [hex(x) for x in sorted(infra_phandles)])
    if not infra_phandles:
        print("no infracfg_ao phandle found; nothing to do")
        return

    # Second pass: rewrite clocks cells whose first cell is an infra phandle.
    o = off_dt
    stack = []
    changed = 0
    while True:
        tag = u32(d, o); o += 4
        if tag == FDT_END:
            break
        if tag == FDT_BEGIN_NODE:
            e = d.index(b"\0", o); name = d[o:e].decode("latin1")
            o = (e + 1 + 3) & ~3
            stack.append(name); continue
        if tag == FDT_END_NODE:
            stack.pop(); continue
        if tag == FDT_NOP:
            continue
        if tag == FDT_PROP:
            ln = u32(d, o); noff = u32(d, o + 4)
            valoff = o + 8
            val = d[valoff:valoff + ln]
            name = sname(noff)
            full = "/".join(stack)
            if name == "clocks" and ln >= 8 and ln % 4 == 0:
                words = list(struct.unpack(f">{ln//4}I", val))
                i = 0
                while i + 1 < len(words):
                    ph = words[i]
                    if ph in infra_phandles:
                        idx = words[i + 1]
                        key = str(idx)
                        if key in mapping:
                            new = mapping[key]
                            if new != idx:
                                struct.pack_into(">I", d, valoff + (i + 1) * 4, new)
                                print(f"  {full}: clock[{i//2}] idx {idx} -> {new}")
                                changed += 1
                        else:
                            print(f"  WARN {full}: clock idx {idx} not in mapping")
                    # #clock-cells for infracfg_ao is 1 -> phandle + 1 cell
                    i += 2
            o = (valoff + ln + 3) & ~3
            continue
        raise RuntimeError(f"bad tag {tag} at {o-4} stack={stack[-3:]}")

    print(f"patched {changed} clock specifiers")
    if inplace:
        open(path, "wb").write(d)
        print("wrote", path)
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dtb", required=True)
    ap.add_argument("--mapping", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..", "board", "x606f", "ifr_clk_vendor_to_mainline.json"))
    ap.add_argument("--inplace", action="store_true")
    ap.add_argument("--output", default=None)
    a = ap.parse_args()
    mapping = json.load(open(a.mapping))
    out = patch(a.dtb, mapping, a.inplace)
    if out and a.output:
        open(a.output, "wb").write(out)
        print("wrote", a.output)


if __name__ == "__main__":
    main()
