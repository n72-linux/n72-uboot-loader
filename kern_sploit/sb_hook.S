/* SPDX-License-Identifier: MIT */
/* Clean-room iOS 4.2.1 (8C148) sb_eval MAC sandbox hook for N72AP.
 *
 * Copied to a _kalloc(0x1000) page by payload.S and entered in Thumb mode
 * via a 12-byte ARM detour at 0x803D1B94 (sb_eval + 0). Position-independent
 * (all code/data references are PC-relative); L_sb_eval_cont holds the
 * sentinel 0xBEEFFACE which payload.S replaces with 0x803D1BA0 at arm time.
 */

	.syntax unified
	.thumb
	.p2align 2
	.globl _sb_hook
	.globl _sb_hook_end
	.thumb_func _sb_hook
_sb_hook:
	push	{r4, r5, r6, r7, lr}
	sub	sp, #276		/* 256 path + 4 len + 16 saved r0..r3 */
	add	r4, sp, #256
	str	r0, [r4, #4]
	str	r1, [r4, #8]
	str	r2, [r4, #12]
	str	r3, [r4, #16]

	ldr	r0, [r3, #20]		/* vnode = vnode_ctx->vnode */
	cmp	r0, #0
	beq	L_call_orig

	movs	r3, #0
	mov	r1, sp
	strb	r3, [r1, #0]
	movs	r3, #255
	str	r3, [r4, #0]		/* len = 255 */
	mov	r2, r4
	ldr	r3, L_vn_getpath
	blx	r3			/* vn_getpath(vnode, buf, &len) */
	cmp	r0, #0
	beq	L_check_paths
	cmp	r0, #28			/* ENOSPC */
	bne	L_call_orig

L_check_paths:
	adr	r1, L_str_mobile
	movs	r2, #19
	bl	L_prefix_eq
	cmp	r0, #0
	beq	L_allow			/* outside /private/var/mobile -> allow */

	adr	r1, L_str_com_apple
	movs	r2, #49
	bl	L_prefix_eq
	cmp	r0, #0
	bne	L_call_orig		/* com.apple preferences -> original */

	adr	r1, L_str_prefs
	movs	r2, #39
	bl	L_prefix_eq
	cmp	r0, #0
	beq	L_call_orig		/* other /private/var/mobile -> original */

L_allow:
	add	r4, sp, #256
	ldr	r0, [r4, #4]		/* restore out_result */
	movs	r3, #0
	str	r3, [r0, #0]
	movs	r3, #8
	strb	r3, [r0, #4]
	add	sp, #276
	pop	{r4, r5, r6, r7, pc}

L_call_orig:
	add	r4, sp, #256
	ldr	r0, [r4, #4]
	ldr	r1, [r4, #8]
	ldr	r2, [r4, #12]
	ldr	r3, [r4, #16]
	add	sp, #276

	ldr	r4, L_sb_eval_cont
	mov	ip, r4
	/* Replay overwritten ARM prologue from 0x803D1B94..0x803D1B9C */
	push	{r4, r5, r6, r7, lr}
	add	r7, sp, #12
	mov	r4, r8
	mov	r5, sl
	mov	r6, fp
	push	{r4, r5, r6}
	adr	r6, L_orig_ret
	adds	r6, #1			/* Thumb return address */
	str	r6, [r7, #4]
	bx	ip

	.p2align 2
L_orig_ret:
	pop	{r4, r5, r6, r7, pc}

/* Compare first r2 bytes of sp (path buf) against r1; returns r0 = 1 if eq, 0 else */
L_prefix_eq:
	mov	r3, sp
1:
	ldrb	r4, [r3]
	ldrb	r5, [r1]
	cmp	r4, r5
	bne	2f
	adds	r3, #1
	adds	r1, #1
	subs	r2, #1
	bne	1b
	movs	r0, #1
	bx	lr
2:
	movs	r0, #0
	bx	lr

	.p2align 2
L_vn_getpath:
	.word	0x80087F53
L_sb_eval_cont:
	.word	0xBEEFFACE

	.p2align 2
L_str_mobile:
	.asciz	"/private/var/mobile"
	.p2align 2
L_str_prefs:
	.asciz	"/private/var/mobile/Library/Preferences"
	.p2align 2
L_str_com_apple:
	.asciz	"/private/var/mobile/Library/Preferences/com.apple"

	.p2align 2
_sb_hook_end:
