//1118584468
#include <stdio.h>
#include <stddef.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#include "library.h"
#ifdef __cplusplus
}
#endif

extern "C" int LLVMFuzzerTestOneInput(uint8_t * Fuzz_Data, size_t Fuzz_Size){
    size_t Fuzz_Size_remain = Fuzz_Size;;
    uint8_t * futag_pos = Fuzz_Data;
    
    //GEN_VAR_FUNCTION
    obj_t * s__o = obj_create();
    //GEN_CSTRING1
    //Read length of str
    if (Fuzz_Size_remain < sizeof(int))  return 0;
    Fuzz_Size_remain -= sizeof(int);
    int futag_str_size;
memcpy(&futag_str_size, futag_pos, sizeof(int));
    futag_pos += sizeof(int);
    if (Fuzz_Size_remain < (size_t)futag_str_size)  return 0;
    Fuzz_Size_remain = Fuzz_Size_remain - (size_t)futag_str_size;
    char * rstr_data = (char *) malloc((futag_str_size + 1)* sizeof(char));
    memset(rstr_data, 0, futag_str_size + 1);
    memcpy(rstr_data, futag_pos, futag_str_size);
    futag_pos += futag_str_size;
    const char * str_data = rstr_data;
    
    //GEN_BUILTIN
    if (Fuzz_Size_remain < sizeof(size_t)  return 0;
    Fuzz_Size_remain = Fuzz_Size_remain - sizeof(size_t);
    size_t b_size;
    memcpy(&b_size, futag_pos, sizeof(size_t));
    futag_pos += sizeof(size_t);
    
    //FUNCTION_CALL
    obj_target(s__o ,str_data ,b_size );
    //FREE
    if (rstr_data) {
        free(rstr_data);
        rstr_data = NULL;
    }
    return 0;
}