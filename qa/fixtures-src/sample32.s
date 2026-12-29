.text
.globl _DllMain
_DllMain:
    mov $1, %eax
    ret
.globl _value
_value:
    mov $42, %eax
    ret
