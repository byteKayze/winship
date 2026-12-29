.text
.globl entry
entry:
    sub $40,%rsp
    movabs $__imp_value,%rax
    call *(%rax)
    add $40,%rsp
    ret
