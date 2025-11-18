#include <xbyak/xbyak.h>
#include <Zydis/Zydis.h>
#include <vector>
#include <cstring>
#include <sys/mman.h>
#include <Windows.h>
#include "ghidra.h"

#define STACK_LOG

#define FS_TEMP_OFFSET 0x1D4
DWORD tlsSlot = 0;

void resolveGS()
{
    const int STACK_MIN = -1024;
    const int STACK_MAX = 1024;
    const int STACK_SIZE = STACK_MAX - STACK_MIN;

    const int STACK_OFFSET = 1024;

    int32_t offset = __readfsdword(FS_TEMP_OFFSET);
#ifdef STACK_LOG
    if (offset <= STACK_MIN || offset >= STACK_MAX)
    {
        printf("Out of bounds offset %d\n", offset);
    }
#endif

    void *tlsStack = TlsGetValue(tlsSlot);
    if (!tlsStack)
    {
        tlsStack = memalign(16, STACK_SIZE + (STACK_OFFSET * 2));
        memset(tlsStack, 0, STACK_SIZE + (STACK_OFFSET * 2));

        // Allow negative indexing
        tlsStack = (void *)((uintptr_t)tlsStack + (STACK_SIZE / 2) + STACK_OFFSET);
        TlsSetValue(tlsSlot, tlsStack);

#ifdef STACK_LOG
        printf("Created tls stack %08X\n", tlsStack);
#endif
    }

    __writefsdword(FS_TEMP_OFFSET, (uintptr_t)tlsStack + offset);
}

void *callbackFuncs[] = {(void *)resolveGS};

using namespace Xbyak::util;

// shadps4

Xbyak::Reg zydisToXbyakRegister(ZydisRegister reg)
{
    if (reg >= ZYDIS_REGISTER_EAX && reg <= ZYDIS_REGISTER_R15D)
    {
        return Xbyak::Reg32(reg - ZYDIS_REGISTER_EAX + Xbyak::Operand::EAX);
    }
    if (reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM31)
    {
        return Xbyak::Xmm(reg - ZYDIS_REGISTER_XMM0 + xmm0.getIdx());
    }
    throw 0;
}
struct WrapInstruction
{
    ZydisDecodedInstruction instruction;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
    uintptr_t address;
};

bool isGsInstruction(WrapInstruction instruction)
{
    for (size_t i = 0; i < instruction.instruction.operand_count_visible; i++)
        if (instruction.operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY && instruction.operands[i].mem.type == ZYDIS_MEMOP_TYPE_MEM && instruction.operands[i].mem.segment == ZYDIS_REGISTER_GS)
            return true;
    return false;
}

std::vector<ZydisRegister> getFreeRegisters(WrapInstruction instruction)
{
    std::vector<ZydisRegister> freeRegisters = {
        ZYDIS_REGISTER_EDI,
        ZYDIS_REGISTER_EBP,
        ZYDIS_REGISTER_EDX,
        ZYDIS_REGISTER_ECX,
        ZYDIS_REGISTER_EBX,
        ZYDIS_REGISTER_EIP, // Last resort...
    };

    for (size_t k = 0; k < instruction.instruction.operand_count_visible; k++)
    {
        if (instruction.operands[k].type == ZYDIS_OPERAND_TYPE_REGISTER)
        {
            for (size_t j = 0; j < freeRegisters.size(); j++)
            {
                if (instruction.operands[k].reg.value == freeRegisters[j])
                {
                    freeRegisters.erase(freeRegisters.begin() + j);
                    j--;
                }
            }
        }

        if (instruction.operands[k].type == ZYDIS_OPERAND_TYPE_MEMORY)
        {
            if (instruction.operands[k].mem.base != ZYDIS_REGISTER_NONE)
            {

                for (size_t j = 0; j < freeRegisters.size(); j++)
                {
                    if (instruction.operands[k].mem.base == freeRegisters[j])
                    {
                        freeRegisters.erase(freeRegisters.begin() + j);
                        j--;
                    }
                }
            }
        }
    }
    return freeRegisters;
}

struct Code : Xbyak::CodeGenerator
{
    uint32_t length;

    Code(uintptr_t address)
        : Xbyak::CodeGenerator(4096, Xbyak::AutoGrow)
    {
        std::vector<WrapInstruction> instructions = {};

        //printf()"Scanning instructions\n");

        ZydisDecoder decoder;
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_COMPAT_32, ZYDIS_STACK_WIDTH_32);

        uintptr_t scan_address = address;
        uint32_t scan_length = 0;
        while (scan_length < 6)
        {
            ZydisDecodedInstruction instruction;
            ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

            if (ZYAN_FAILED(ZydisDecoderDecodeFull(&decoder, (void *)scan_address, 16, &instruction, operands)))
            {
                printf("Failed disassembling\n");
                return;
            }

            WrapInstruction ins;
            ins.instruction = instruction;
            for (size_t i = 0; i < ZYDIS_MAX_OPERAND_COUNT; i++)
                memcpy(&ins.operands[i], &operands[i], sizeof(ZydisDecodedOperand));
            ins.address = scan_address;

            instructions.push_back(ins);

            scan_address += instruction.length;
            scan_length += instruction.length;
        }

        // printf("Found %d instructions\n", instructions.size());

        for (size_t i = 0; i < instructions.size(); i++)
        {
            if (isGsInstruction(instructions[i]))
            {
                // printf("Generating replacement\n");
                if (!this->genReplacement(instructions[i]))
                {
                    printf("Failed generating a replacement %08X\n", instructions[i].address);
                    return;
                }
            }
            else
            {
                // printf("Copying code\n");
                if (!this->copyCode(instructions[i]))
                {
                    printf("Failed generating code %08X\n", instructions[i].address);
                    return;
                }
            }
        }

        // Jump back
        {
            void *code_address_ptr = malloc(sizeof(uintptr_t));
            memcpy(code_address_ptr, &scan_address, sizeof(uintptr_t));

            this->jmp(ptr[code_address_ptr], Xbyak::CodeGenerator::T_AUTO);
        }

        this->length = scan_length;
    }

    bool genReplacement(WrapInstruction instruction)
    {
        std::vector<ZydisRegister> freeRegisters = getFreeRegisters(instruction);
        if (freeRegisters.size() < 1)
        {
            printf("Not enough free registers\n");
            return false;
        }

        auto freeRegister = getFreeRegisters(instruction)[0];
        auto freeRegisterXybak = zydisToXbyakRegister(freeRegister);

        ZydisDecodedOperand gsOperand;
        for (size_t i = 0; i < instruction.instruction.operand_count_visible; i++)
        {
            if (instruction.operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY && instruction.operands[i].mem.type == ZYDIS_MEMOP_TYPE_MEM && instruction.operands[i].mem.segment == ZYDIS_REGISTER_GS)
            {
                gsOperand = instruction.operands[i];
                break;
            }
        }

        // this->int3();

        this->pushfd();
        this->pushad();
        {
            // Set offset to temp
            this->push(freeRegisterXybak);
            this->mov(freeRegisterXybak, gsOperand.mem.disp.value);
            if (gsOperand.mem.base != ZYDIS_REGISTER_NONE)
                this->add(freeRegisterXybak, zydisToXbyakRegister(gsOperand.mem.base));
            this->putSeg(fs);
            this->mov(dword[FS_TEMP_OFFSET], freeRegisterXybak);
            this->pop(freeRegisterXybak);
            
            // Call resolve gs
            this->call(ptr[callbackFuncs]);
        }
        this->popad();
        this->popfd();

        // backup
        this->push(freeRegisterXybak);
        {
            this->putSeg(fs);
            this->mov(freeRegisterXybak, dword[FS_TEMP_OFFSET]);

            // Original code
            {
                ZydisEncoderRequest req;
                memset(&req, 0, sizeof(ZydisEncoderRequest));

                for (size_t i = 0; i < instruction.instruction.operand_count_visible; i++)
                {
                    if (instruction.operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY && instruction.operands[i].mem.type == ZYDIS_MEMOP_TYPE_MEM && instruction.operands[i].mem.segment == ZYDIS_REGISTER_GS)
                    {
                        instruction.operands[i].mem.disp.value = 0;
                        instruction.operands[i].mem.base = freeRegister;
                        instruction.operands[i].mem.segment = ZYDIS_REGISTER_NONE;

                        instruction.instruction.attributes &= ~ZYDIS_ATTRIB_HAS_SEGMENT_GS;
                    }
                }

                ZydisEncoderDecodedInstructionToEncoderRequest(&instruction.instruction, instruction.operands, instruction.instruction.operand_count_visible, &req);

                for (size_t i = 0; i < instruction.instruction.operand_count_visible; i++)
                {
                    switch (instruction.operands[i].type)
                    {
                    case ZYDIS_OPERAND_TYPE_IMMEDIATE:
                    {
                        if (instruction.operands[i].imm.is_relative)
                        {
                            uintptr_t solved = instruction.address + instruction.operands[i].imm.value.u + instruction.instruction.length;
                            void *ptr = malloc(sizeof(uintptr_t));
                            memcpy(ptr, &solved, sizeof(uintptr_t));

                            req.operands[i].type = ZYDIS_OPERAND_TYPE_MEMORY;
                            req.operands[i].mem.displacement = (intptr_t)ptr;
                            req.operands[i].mem.size = sizeof(uintptr_t);
                            req.operands[i].mem.base = ZYDIS_REGISTER_NONE;
                            req.operands[i].mem.scale = 0;
                            req.operands[i].mem.index = ZYDIS_REGISTER_NONE;
                        }
                        break;
                    }
                    }
                }

                uint8_t *encoded = (uint8_t *)malloc(16);
                ZyanUSize encoded_length = 16;
                if (ZYAN_FAILED(ZydisEncoderEncodeInstruction(&req, encoded, &encoded_length)))
                {
                    printf("Failed to encode instruction (genReplacement)\n");

                    free(encoded);
                    return false;
                }

                this->db(encoded, encoded_length);
            }
        }
        this->pop(freeRegisterXybak);

        return true;
    }

    bool copyCode(WrapInstruction instruction)
    {
        ZydisEncoderRequest req;
        memset(&req, 0, sizeof(ZydisEncoderRequest));

        ZydisEncoderDecodedInstructionToEncoderRequest(&instruction.instruction, instruction.operands, instruction.instruction.operand_count_visible, &req);

        for (size_t i = 0; i < instruction.instruction.operand_count_visible; i++)
        {
            switch (instruction.operands[i].type)
            {
            case ZYDIS_OPERAND_TYPE_IMMEDIATE:
            {
                if (instruction.operands[i].imm.is_relative)
                {
                    uintptr_t solved = instruction.address + instruction.operands[i].imm.value.u + instruction.instruction.length;
                    void *ptr = malloc(sizeof(uintptr_t));
                    memcpy(ptr, &solved, sizeof(uintptr_t));

                    req.operands[i].type = ZYDIS_OPERAND_TYPE_MEMORY;
                    req.operands[i].mem.displacement = (intptr_t)ptr;
                    req.operands[i].mem.size = sizeof(uintptr_t);
                    req.operands[i].mem.base = ZYDIS_REGISTER_NONE;
                    req.operands[i].mem.scale = 0;
                    req.operands[i].mem.index = ZYDIS_REGISTER_NONE;
                }
                break;
            }
            }
        }

        uint8_t *encoded = (uint8_t *)malloc(16);
        ZyanUSize encoded_length = 16;
        if (ZYAN_FAILED(ZydisEncoderEncodeInstruction(&req, encoded, &encoded_length)))
        {
            printf("Failed to encode instruction (copyCode)\n");

            free(encoded);
            return false;
        }

        this->db(encoded, encoded_length);
        return true;
    }
};

__attribute__((constructor))
void init()
{
    struct GSEntry
    {
        uintptr_t address;
        uint32_t length;

        uint8_t cache[16];
    };

    std::vector<GSEntry> gs = {};

    for (size_t i = 0; i < ADDRESSES.size(); i++)
    {
        ZydisDecoder decoder;
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_COMPAT_32, ZYDIS_STACK_WIDTH_32);

        ZydisDecodedInstruction instruction;
        ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

        if (ZYAN_FAILED(ZydisDecoderDecodeFull(&decoder, (void *)ADDRESSES[i], 16, &instruction, operands)))
        {
            printf("%08X failed to decode\n", ADDRESSES[i]);
            break;
        }

        GSEntry entry;
        entry.address = ADDRESSES[i];
        entry.length = instruction.length;
        memcpy(entry.cache, (void *)ADDRESSES[i], instruction.length);

        gs.push_back(entry);
    }

    for (size_t i = 0; i < gs.size(); i++)
    {
        if (memcmp((void *)gs[i].address, (void *)gs[i].cache, gs[i].length) != 0)
            continue;

        Code c(gs[i].address);
        c.ready();

        void *code = memalign(16, c.getSize());
        mprotect((void *)code, c.getSize(), PROT_READ | PROT_WRITE | PROT_EXEC);

        memcpy(code, c.getCode(), c.getSize());

        ZydisDecoder decoder;
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_COMPAT_32, ZYDIS_STACK_WIDTH_32);

        uintptr_t print_address = (uintptr_t)c.getCode();
        uintptr_t print_length = (uintptr_t)c.getSize();
        while (true)
        {
            ZydisDecodedInstruction instruction;
            ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];

            if (ZYAN_FAILED(ZydisDecoderDecodeFull(&decoder, (void *)print_address, print_length, &instruction, operands)))
                break;

            print_address += instruction.length;
            print_length -= instruction.length;
        }

        memset((void *)gs[i].address, 0x90, gs[i].length);

        void *code_address_ptr = malloc(sizeof(uintptr_t));
        memcpy(code_address_ptr, &code, sizeof(uintptr_t));

        Xbyak::CodeGenerator p;
        p.jmp(ptr[code_address_ptr], Xbyak::CodeGenerator::T_AUTO);
        p.ready();

        memcpy((void *)gs[i].address, p.getCode(), p.getSize());
    }

    tlsSlot = TlsAlloc();
    if (tlsSlot == TLS_OUT_OF_INDEXES)
    {
        printf("Error allocating Thread Local Storage\n");
    }

    printf("Patched %d\n", gs.size());
}