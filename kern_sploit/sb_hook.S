/* SPDX-License-Identifier: MIT */
/* iOS 4.2.1 (8C148) sb_eval MAC sandbox hook for N72AP, structured after the
 * greenpois0n stock patch (config: ORIG1/ORIG2/JUMPTO/DVP_STRUCT_OFFSET=0x14).
 *
 * Copied to a _kalloc(0x1000) page by payload.S and entered in Thumb mode
 * through an 8-byte ARM detour at sb_eval+0:
 *     sb_eval+0: ldr pc, [pc, #-4]     ; E51FF004
 *     sb_eval+4: .word <page + 1>      ; this hook (Thumb)
 * sb_eval+0 (ORIG1) and sb_eval+4 (ORIG2) are overwritten, so this patch
 * executes them itself (ARM) and then branches to sb_eval+8 (JUMPTO),
 * which is left intact and runs the original third instruction.
 *
 * Register discipline: only r0-r4 are pushed/clobbered; r5-r11 are never
 * touched in Thumb code.
 */

    .syntax unified
    .thumb
    .p2align 2
    .globl _sb_hook
    .globl _sb_hook_end
_sb_hook:
    push    {r0-r4, lr}          /* save args r0-r3, scratch r4, caller lr */
    sub     sp, #0x44            /* sp+0..0x3F: path buf; sp+0x40: length */

    /* vnode = ctx->dvp (stock: ldr r4,[r3,#CONFIG_DVP_STRUCT_OFFSET=0x14]).
     * Kernel-VA guard added so a bogus ctx cannot fault here. */
    movs    r1, #1
    lsls    r1, r1, #31          /* r1 = 0x80000000 */
    cmp     r3, r1
    blo     actually_eval
    ldr     r4, [r3, #0x14]
    cmp     r4, r1
    blo     actually_eval

    /* vn_getpath(vnode, buf, &len) with len = 0x40 (stock) */
    mov     r1, sp
    movs    r0, #0x40
    add     r2, sp, #0x40
    str     r0, [r2]
    mov     r0, r4
    ldr     r3, L_vn_getpath
    blx     r3
    cmp     r0, #28              /* ENOSPC: use the truncated path, as stock does */
    beq     L_path_ok
    cmp     r0, #0
    bne     actually_eval
L_path_ok:

    /* not under /private/var/mobile -> allow */
    mov     r0, sp
    adr     r1, L_var_mobile
    movs    r2, #19
    ldr     r3, L_memcmp
    blx     r3
    cmp     r0, #0
    bne     L_allow

    /* com.apple preferences -> original evaluation */
    mov     r0, sp
    adr     r1, L_com_apple
    movs    r2, #49
    ldr     r3, L_memcmp
    blx     r3
    cmp     r0, #0
    beq     actually_eval

    /* other /private/var/mobile/Library/Preferences -> allow; anything
     * else under /private/var/mobile -> original evaluation */
    mov     r0, sp
    adr     r1, L_prefs
    movs    r2, #39
    ldr     r3, L_memcmp
    blx     r3
    cmp     r0, #0
    bne     actually_eval

L_allow:
    /* sb_result = {0, 8} at out_result (r0 as saved at entry) */
    add     sp, #0x44
    pop     {r0}                 /* out_result */
    movs    r1, #0
    str     r1, [r0, #0]
    movs    r1, #8
    strb    r1, [r0, #4]
    pop     {r1-r4, pc}          /* return to the caller of sb_eval */

actually_eval:
    add     sp, #0x44
    ldr     r0, [sp, #20]        /* saved caller lr (6th pushed word) */
    mov     lr, r0
    ldr     r1, L_jumpto         /* sb_eval+8 */
    mov     r9, r1
    pop     {r0-r4}              /* restore args and r4 */
    add     sp, #4               /* drop saved-lr slot */
    .p2align 2                   /* bx pc needs a 4-aligned address */
    bx      pc                   /* Thumb -> ARM (target is the next word) */
    mov     r8, r8
.arm
    .p2align 2
    .word   0xE92D40F0           /* ORIG1: push {r4-r7, lr}  (sb_eval+0) */
    .word   0xE28D700C           /* ORIG2: add  r7, sp, #12  (sb_eval+4) */
    bx      r9                   /* JUMPTO: sb_eval+8 */

.thumb
    .p2align 2
L_vn_getpath:  .word 0x80087F53  /* _vn_getpath | 1 (Thumb) */
L_memcmp:      .word 0x800617D7  /* _memcmp | 1 (Thumb) */
L_jumpto:      .word 0x803D1B9C  /* sb_eval + 8 */
L_sentinel:    .word 0xBEEFFACE  /* unused marker; verify_bin.py checks for it */

    .p2align 2
L_var_mobile:
    .asciz  "/private/var/mobile"
    .p2align 2
L_prefs:
    .asciz  "/private/var/mobile/Library/Preferences"
    .p2align 2
L_com_apple:
    .asciz  "/private/var/mobile/Library/Preferences/com.apple"

    .p2align 2
_sb_hook_end:
