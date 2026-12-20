#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "checkV4.h"
#include "linkedlist.h"
#include "logging.h"
#include "misc.h"
#include "packet_plugin_rjv3_priv.h"
#include "packet_plugin_rjv3_prop.h"

void print_log(const char *level, const char *func, const char *format, ...) {
    (void)level;
    (void)func;
    (void)format;
}

void print_log_raw(const char *format, ...) {
    (void)format;
}

static void test_my_itoa(void) {
    char buf[32];
    assert(strcmp(my_itoa(0, buf, 10), "0") == 0);
    assert(strcmp(my_itoa(12345, buf, 10), "12345") == 0);
    assert(strcmp(my_itoa(-42, buf, 10), "-42") == 0);
    assert(strcmp(my_itoa(-1, buf, 10), "-1") == 0);
    assert(strcmp(my_itoa(255, buf, 16), "ff") == 0);

    char expected_min[32];
    snprintf(expected_min, sizeof(expected_min), "%d", INT_MIN);
    assert(strcmp(my_itoa(INT_MIN, buf, 10), expected_min) == 0);
}

static void test_gbk2utf8(void) {
    // 华农锐捷服务名 ServiceHex 里的 GBK 字节序列："有线1x上网"
    const uint8_t gbk_service[] = {0xd3, 0xd0, 0xcf, 0xdf, '1', 'x', 0xc9, 0xcf, 0xcd, 0xf8};
    char out[64] = {0};
    gbk2utf8((const char *)gbk_service, sizeof(gbk_service), out, sizeof(out));
    assert(strcmp(out, "有线1x上网") == 0);

    // 边界：空输入、非法单字节尾部不会越界且保证以 NUL 结尾
    const uint8_t truncated_gbk[] = {'A', 0xd3};
    memset(out, 0x7f, sizeof(out));
    gbk2utf8((const char *)truncated_gbk, sizeof(truncated_gbk), out, sizeof(out));
    assert(out[0] == 'A');
    assert(out[sizeof(out) - 1] == 0x7f || strlen(out) < sizeof(out));
}

static void test_rjv3_prop_modify_and_serialize(void) {
    LIST_ELEMENT *list = NULL;
    LIST_ELEMENT *mods = NULL;
    uint8_t orig_val[] = {0x01, 0x02, 0x03, 0x04};
    uint8_t longer_val[] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

    assert(append_rjv3_prop(&list, 0x6f, orig_val, sizeof(orig_val)) > 0);
    assert(append_rjv3_prop(&mods, 0x6f, longer_val, sizeof(longer_val)) > 0);

    // Replacing a field with a different length must produce exact serialized length.
    int delta = modify_rjv3_prop_list(list, mods);
    assert(delta == 2);

    uint8_t buf[64] = {0};
    int written = append_rjv3_prop_list_to_buffer(list, buf, sizeof(buf));
    int expected_len = (int)(sizeof(RJ_PROP_HEADER1) + sizeof(RJ_PROP_HEADER2) + sizeof(longer_val));
    assert(written == expected_len);
    assert(buf[0] == 0x1a);
    assert(buf[1] == (uint8_t)expected_len);
    assert(buf[6] == 0x6f);
    assert(memcmp(buf + 8, longer_val, sizeof(longer_val)) == 0);

    // Buffer too small must return -1 (not wrap around to SIZE_MAX).
    assert(append_rjv3_prop_list_to_buffer(list, buf, expected_len - 1) == -1);

    destroy_rjv3_prop_list(&list);
    destroy_rjv3_prop_list(&mods);
}

static void test_rjv3_malformed_parse(void) {
    LIST_ELEMENT *parsed = NULL;
    // Bare prop with magic OK, type 0x3c, but declared length (0xff) exceeds remaining buffer.
    uint8_t bad_buf[] = {0x00, 0x00, 0x13, 0x11, 0x3c, 0xff, 'h', 'i'};
    assert(parse_rjv3_buf_to_prop_list(&parsed, bad_buf, sizeof(bad_buf), TRUE) == FAILURE);
    destroy_rjv3_prop_list(&parsed);

    // Valid bare prop followed by valid echo-key-like prop
    uint8_t good_buf[] = {
        0x00, 0x00, 0x13, 0x11, 0x3c, 0x04, 'O', 'K',
        0x00, 0x00, 0x13, 0x11, 0x01, 0x0c, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9
    };
    assert(parse_rjv3_buf_to_prop_list(&parsed, good_buf, sizeof(good_buf), TRUE) == SUCCESS);
    RJ_PROP *msg = find_rjv3_prop(parsed, 0x3c);
    assert(msg != NULL);
    assert(PROP_TO_CONTENT_SIZE(msg) == 2);
    assert(memcmp(msg->content, "OK", 2) == 0);
    destroy_rjv3_prop_list(&parsed);
}

static void test_checkV4_and_computePwd_no_overflow(void) {
    // All 16 bytes >= 0x80 with ((signed char)s[0] + (signed char)s[3]) == -6,
    // which maps to (2^32 - 6) % 5 == 0 -> case 0 worst-case 193-byte write into wtmp.
    uint8_t worst_case_case0[16] = {
        0xfe, 0xff, 0xff, 0xfc, 0xff, 0x80, 0x90, 0xa0,
        0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0xfe, 0xfd, 0x81
    };
    assert((((uint32_t)((signed char)worst_case_case0[0] + (signed char)worst_case_case0[3])) % 5u) == 0u);
    unsigned char *v4 = computeV4(worst_case_case0, 16);
    assert(v4 != NULL);
    for (int i = 0; i < 128; i++) {
        unsigned char c = v4[i];
        assert((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));
    }

    // Exercise all 5 check types (0..4)
    for (int t = 0; t < 5; t++) {
        uint8_t seed[16] = {0};
        seed[0] = (uint8_t)t;
        unsigned char *res = computeV4(seed, 16);
        assert(res != NULL);
    }

    // Long username and password must not overflow computePwd's stack buffer
    const char *long_user = "student_account_with_a_very_long_name_exceeding_40_bytes_1234";
    const char *long_pass = "password_that_is_also_longer_than_40_bytes_to_test_bounds_123";
    char *pwd_hash = computePwd(worst_case_case0, long_user, long_pass);
    assert(pwd_hash != NULL);
}

int main(void) {
    test_my_itoa();
    test_gbk2utf8();
    test_rjv3_prop_modify_and_serialize();
    test_rjv3_malformed_parse();
    test_checkV4_and_computePwd_no_overflow();
    return 0;
}
