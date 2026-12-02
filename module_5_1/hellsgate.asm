.data
    wSystemCall DWORD 0h

.code

HellsGate PROC
    mov wSystemCall, 0h
    mov wSystemCall, ecx
    ret
HellsGate ENDP

HellDescent PROC
    mov r10, rcx
    mov eax, wSystemCall
    syscall
    ret
HellDescent ENDP

end

