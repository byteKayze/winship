.text
.globl DllMain
DllMain:
    mov $1, %eax
    ret
.globl value
value:
    mov $42, %eax
    ret
