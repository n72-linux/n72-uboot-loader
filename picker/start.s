/* start.s — minimal crt0 for armv6 iOS freestanding userland binaries */
    .text
    .globl start
    .align 2
start:
    ldr r0, [sp]
    add r1, sp, #4
    add r2, r1, r0, lsl #2
    add r2, r2, #4
    bic sp, sp, #7
    bl _main
    bl _exit
1:  b 1b
