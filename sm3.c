#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

// SM3算法的结构体
typedef struct {
    uint32_t iv[8];        // 初始哈希值的缓冲区
    uint8_t  buf[64];      // 消息缓冲区
    uint32_t cur_len;      // 当前缓冲区长度(字节)
    uint64_t total_len;    // 消息总长度(比特)
} sm3_ctx_t;

// 初始向量
#define SM3_IV_A 0x7380166f
#define SM3_IV_B 0x4914b2b9
#define SM3_IV_C 0x172442d7
#define SM3_IV_D 0xda8a0600
#define SM3_IV_E 0xa96f30bc
#define SM3_IV_F 0x163138aa
#define SM3_IV_G 0xe38dee4d
#define SM3_IV_H 0xb0fb0e4e

// 常量T
#define SM3_T0 0x79cc4519
#define SM3_T1 0x7a879d8a

// 压缩函数
#define SM3_FF0(x, y, z) ((x) ^ (y) ^ (z))
#define SM3_FF1(x, y, z) (((x) & (y)) | ((x) & (z)) | ((y) & (z)))
#define SM3_GG0(x, y, z) ((x) ^ (y) ^ (z))
#define SM3_GG1(x, y, z) (((x) & (y)) | ((~(x)) & (z)))

// 辅助函数
#define SM3_ROL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define SM3_P0(x) ((x) ^ SM3_ROL(x, 9) ^ SM3_ROL(x, 17))
#define SM3_P1(x) ((x) ^ SM3_ROL(x, 15) ^ SM3_ROL(x, 23))

// 初始化上下文
void sm3_init(sm3_ctx_t *ctx) {
    memset(ctx, 0, sizeof(sm3_ctx_t));
    ctx->iv[0] = SM3_IV_A;
    ctx->iv[1] = SM3_IV_B;
    ctx->iv[2] = SM3_IV_C;
    ctx->iv[3] = SM3_IV_D;
    ctx->iv[4] = SM3_IV_E;
    ctx->iv[5] = SM3_IV_F;
    ctx->iv[6] = SM3_IV_G;
    ctx->iv[7] = SM3_IV_H;
}

// 消息扩展
static void sm3_expand(const uint8_t block[64], uint32_t w[68], uint32_t w1[64]) {
    int j;
    // 扩展为W[0..15]
    for (j = 0; j < 16; j++) {
        w[j] = (uint32_t)block[j*4] << 24 |
               (uint32_t)block[j*4+1] << 16 |
               (uint32_t)block[j*4+2] << 8 |
               (uint32_t)block[j*4+3];
    }
    // 扩展为W[16..67]
    for (j = 16; j < 68; j++) {
        w[j] = SM3_P1(w[j-16] ^ w[j-9] ^ SM3_ROL(w[j-3], 15)) ^
               SM3_ROL(w[j-13], 7) ^ w[j-6];
    }
    // 扩展为W'[0..63]
    for (j = 0; j < 64; j++) {
        w1[j] = w[j] ^ w[j+4];
    }
}

// 压缩函数
static void sm3_compress(sm3_ctx_t *ctx) {
    uint32_t w[68], w1[64];
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t ss1, ss2, tt1, tt2;
    int j;

    sm3_expand(ctx->buf, w, w1);

    a = ctx->iv[0];
    b = ctx->iv[1];
    c = ctx->iv[2];
    d = ctx->iv[3];
    e = ctx->iv[4];
    f = ctx->iv[5];
    g = ctx->iv[6];
    h = ctx->iv[7];

    for (j = 0; j < 64; j++) {
        uint32_t t = (j < 16) ? SM3_T0 : SM3_T1;
        
        ss1 = SM3_ROL(SM3_ROL(a, 12) + e + SM3_ROL(t, j), 7);
        ss2 = ss1 ^ SM3_ROL(a, 12);
        
        if (j < 16) {
            tt1 = SM3_FF0(a, b, c) + d + ss2 + w1[j];
            tt2 = SM3_GG0(e, f, g) + h + ss1 + w[j];
        } else {
            tt1 = SM3_FF1(a, b, c) + d + ss2 + w1[j];
            tt2 = SM3_GG1(e, f, g) + h + ss1 + w[j];
        }

        d = c;
        c = SM3_ROL(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = SM3_ROL(f, 19);
        f = e;
        e = SM3_P0(tt2);
    }

    ctx->iv[0] ^= a;
    ctx->iv[1] ^= b;
    ctx->iv[2] ^= c;
    ctx->iv[3] ^= d;
    ctx->iv[4] ^= e;
    ctx->iv[5] ^= f;
    ctx->iv[6] ^= g;
    ctx->iv[7] ^= h;
}

// 更新消息
void sm3_update(sm3_ctx_t *ctx, const uint8_t *data, size_t len) {
    while (len > 0) {
        size_t fill = 64 - ctx->cur_len;
        if (fill > len) fill = len;
        
        memcpy(ctx->buf + ctx->cur_len, data, fill);
        ctx->cur_len += fill;
        data += fill;
        len -= fill;

        if (ctx->cur_len == 64) {
            sm3_compress(ctx);
            ctx->total_len += 512;
            ctx->cur_len = 0;
        }
    }
}

// 完成哈希计算
void sm3_final(sm3_ctx_t *ctx, uint8_t hash[32]) {
    // 记录剩余数据长度
    ctx->total_len += ctx->cur_len * 8;
    
    // 填充100...
    ctx->buf[ctx->cur_len++] = 0x80;
    
    // 如果剩余空间不足8字节(存储长度)，先压缩一次
    if (ctx->cur_len > 56) {
        while (ctx->cur_len < 64) ctx->buf[ctx->cur_len++] = 0x00;
        sm3_compress(ctx);
        ctx->cur_len = 0;
    }
    
    // 填充0直到56字节
    while (ctx->cur_len < 56) ctx->buf[ctx->cur_len++] = 0x00;
    
    // 填充消息总长度(64位)
    uint64_t len = ctx->total_len;
    ctx->buf[56] = (len >> 56) & 0xFF;
    ctx->buf[57] = (len >> 48) & 0xFF;
    ctx->buf[58] = (len >> 40) & 0xFF;
    ctx->buf[59] = (len >> 32) & 0xFF;
    ctx->buf[60] = (len >> 24) & 0xFF;
    ctx->buf[61] = (len >> 16) & 0xFF;
    ctx->buf[62] = (len >> 8) & 0xFF;
    ctx->buf[63] = len & 0xFF;
    
    // 最后一次压缩
    sm3_compress(ctx);
    
    // 输出哈希值
    int i;
    for (i = 0; i < 8; i++) {
        hash[i*4] = (ctx->iv[i] >> 24) & 0xFF;
        hash[i*4+1] = (ctx->iv[i] >> 16) & 0xFF;
        hash[i*4+2] = (ctx->iv[i] >> 8) & 0xFF;
        hash[i*4+3] = ctx->iv[i] & 0xFF;
    }
}

// 直接计算数据哈希
void sm3_hash(const uint8_t *data, size_t len, uint8_t hash[32]) {
    sm3_ctx_t ctx;
    sm3_init(&ctx);
    sm3_update(&ctx, data, len);
    sm3_final(&ctx, hash);
}

// 计算两个哈希值的比特差异数
int count_bit_differences(const uint8_t hash1[32], const uint8_t hash2[32]) {
    int count = 0;
    int i; 
    for (i = 0; i < 32; i++) {
        uint8_t diff = hash1[i] ^ hash2[i];
        // 计算每个字节中不同的比特数量(统计1的个数)
        count += __builtin_popcount(diff); // GCC内置函数高效统计比特数
    }
    return count;
}

// 翻转特定位置的比特(确保不越界)
void flip_specific_bit(char *str, size_t str_len, int flip_index) {
    if (str_len == 0) return;
    
    // 计算要翻转的字节索引和比特索引(使用循环确保不越界)
    int byte_idx = flip_index % str_len;    // 要翻转的字符索引(循环计算)
    int bit_idx = flip_index % 8;           // 要翻转的比特位0-7(从最低位开始)
    
    // 翻转指定位置的比特(异或1)
    str[byte_idx] ^= (1 << bit_idx);
}

// 测试雪崩效应(5次特定比特翻转)
void test_avalanche_effect() {
    char input[1024];
    uint8_t original_hash[32];
    uint8_t modified_hash[32];
    char modified_input[1024];
    
    printf("\n========================================\n");
    printf("          SM3 雪崩效应测试(5次比特翻转)          \n");
    printf("========================================\n");
    printf("说明: 每次测试翻转输入字符串1个比特，共执行5次\n");
    printf("========================================\n\n");
    
    // 获取用户输入
    printf("请输入用于测试的字符串(将被翻转5个不同的比特位): ");
    if (fgets(input, sizeof(input), stdin) == NULL) {
        printf("输入失败\n");
        return;
    }
    
    // 去除换行符
    size_t str_len = strlen(input);
    if (str_len > 0 && input[str_len - 1] == '\n') {
        input[str_len - 1] = '\0';
        str_len--;
    }
    
    if (str_len == 0) {
        printf("输入字符串不能为空\n");
        return;
    }
    
    // 计算原始字符串的哈希值作为基准值
    sm3_hash((const uint8_t*)input, str_len, original_hash);
    printf("基准数据:\n");
    printf("原始字符串: %s\n", input);
    printf("原始哈希值: ");
    int i;
    for ( i = 0; i < 32; i++) {
        printf("%02x", original_hash[i]);
    }
    printf("\n\n");
    
    // 执行5次特定比特翻转测试
    int test_round;
    for ( test_round = 1; test_round <= 5; test_round++) {
        printf("========================================\n");
        printf("第%d次比特翻转测试:\n", test_round);
        
        // 复制原始数据，作为修改的基准
        strcpy(modified_input, input);
        
        // 翻转指定位置的比特(每次翻转不同比特位，用test_round作为比特索引)
        flip_specific_bit(modified_input, str_len, test_round - 1);
        
        // 计算修改后字符串的哈希
        sm3_hash((const uint8_t*)modified_input, str_len, modified_hash);
        
        // 计算比特差异数
        int diff_bits = count_bit_differences(original_hash, modified_hash);
        float diff_ratio = (diff_bits / 256.0) * 100;
        
        // 输出测试结果
        printf("翻转说明: 第%d个字符的第%d位比特(0-7从最低位开始)\n",
               (test_round - 1) % str_len + 1, (test_round - 1) % 8);
        printf("修改后字符串: %s\n", modified_input);
        printf("修改后哈希值: ");
        int i;
        for (i = 0; i < 32; i++) {
            printf("%02x", modified_hash[i]);
        }
        printf("\n比特差异数: %d / 256\n", diff_bits);
        printf("差异比例: %.2f%%\n", diff_ratio);
        
        // 判断是否符合雪崩效应(通常45%-55%为合理范围)
        if (diff_ratio >= 45.0 && diff_ratio <= 55.0) {
            printf("本次测试: 符合雪崩效应(差异在合理范围)\n");
        } else {
            printf("本次测试: 不符合雪崩效应(差异超出合理范围)\n");
        }
        printf("========================================\n\n");
    }
    
    // 测试总结
    printf("测试总结\n");
    printf("SM3算法目标: 输入1比特变化 → 输出约50%%比特变化\n");
    printf("测试结果的差异应在45%%-55%%之间，表明算法符合雪崩效应要求\n");
    printf("========================================\n\n");
}

// 碰撞测试：生成10000组随机输入并检测哈希碰撞
void test_collision() {
    const int TEST_COUNT = 10000;
    // 为了节省内存，使用固定长度的随机输入(8字节)
    const int INPUT_LEN = 8;
    uint8_t inputs[TEST_COUNT][INPUT_LEN];
    uint8_t hashes[TEST_COUNT][32];
    int collision_found = 0;
    clock_t start, end;
    double cpu_time_used;

    printf("\n========================================\n");
    printf("          SM3 碰撞测试(10000组随机输入)          \n");
    printf("========================================\n");
    printf("测试说明: 生成%d组随机输入数据，检测是否存在哈希碰撞\n", TEST_COUNT);
    printf("输入长度: %d字节  哈希长度: 32字节\n", INPUT_LEN);
    printf("========================================\n\n");

    // 初始化随机数生成器
    srand((unsigned int)time(NULL));
    start = clock();

    // 生成随机输入并计算哈希
    printf("正在生成随机数据并计算哈希值...\n");
    int i;
    for ( i = 0; i < TEST_COUNT; i++) {
        // 生成随机输入
        int j;
        for ( j = 0; j < INPUT_LEN; j++) {
            inputs[i][j] = (uint8_t)(rand() % 256);
        }
        // 计算哈希值
        sm3_hash(inputs[i], INPUT_LEN, hashes[i]);
        
        // 每1000组输出一次进度
        if ((i + 1) % 1000 == 0) {
            printf("已完成 %d/%d 组数据处理\n", i + 1, TEST_COUNT);
        }
    }

    // 检测碰撞
    printf("\n正在检测哈希碰撞...\n");
    for (i = 0; i < TEST_COUNT && !collision_found; i++) {
        int j;
		for (j = i + 1; j < TEST_COUNT && !collision_found; j++) {
            // 比较哈希值
            if (memcmp(hashes[i], hashes[j], 32) == 0) {
                // 检查输入是否不同
                if (memcmp(inputs[i], inputs[j], INPUT_LEN) != 0) {
                    collision_found = 1;
                    printf("\n发现碰撞!\n");
                    printf("输入1: ");
                    int k;
					for (k = 0; k < INPUT_LEN; k++) {
                        printf("%02x ", inputs[i][k]);
                    }
                    printf("\n输入2: ");
                    for (k = 0; k < INPUT_LEN; k++) {
                        printf("%02x ", inputs[j][k]);
                    }
                    printf("\n哈希值: ");
                    for (k = 0; k < 32; k++) {
                        printf("%02x", hashes[i][k]);
                    }
                    printf("\n");
                }
            }
        }
        // 每1000组输出一次进度
        if ((i + 1) % 1000 == 0) {
            printf("已检测 %d/%d 组数据对比\n", i + 1, TEST_COUNT);
        }
    }

    end = clock();
    cpu_time_used = ((double) (end - start)) / CLOCKS_PER_SEC;

    // 输出测试结果
    printf("\n========================================\n");
    if (collision_found) {
        printf("测试结果: 发现哈希碰撞!\n");
    } else {
        printf("测试结果: 在%d组随机输入中未发现哈希碰撞\n", TEST_COUNT);
    }
    printf("测试耗时: %.2f秒\n", cpu_time_used);
    printf("========================================\n\n");
}

// 主函数提供菜单选择
int main() {
    char input[1024];  // 存储用户输入
    uint8_t hash[32];  // 存储哈希结果
    int choice;

    // 程序介绍
    printf("========================================\n");
    printf("           SM3 哈希算法演示程序           \n");
    printf("========================================\n");
    printf("支持功能:字符串哈希计算 + 雪崩效应测试(5次比特翻转) + 碰撞测试\n");
    printf("========================================\n\n");

    do {
        // 显示菜单
        printf("请选择功能:\n");
        printf("1. 计算字符串的SM3哈希\n");
        printf("2. 测试SM3的雪崩效应(5次特定比特翻转)\n");
        printf("3. 测试SM3的抗碰撞性(10000组随机输入)\n");
        printf("4. 退出程序\n");
        printf("请输入选择(1-4): ");
        
        // 获取用户选择(处理输入错误)
        if (scanf("%d", &choice) != 1) {
            printf("错误: 请输入数字1-4\n\n");
            while (getchar() != '\n');  // 清空输入缓冲区
            choice = 0;
            continue;
        }
        while (getchar() != '\n');  // 清空输入缓冲区

        switch (choice) {
            case 1:
                // 计算字符串哈希
                printf("\n请输入要计算SM3哈希的字符串: ");
                if (fgets(input, sizeof(input), stdin) != NULL) {
                    // 去除换行符
                    size_t len = strlen(input);
                    if (len > 0 && input[len - 1] == '\n') {
                        input[len - 1] = '\0';
                        len--;
                    }

                    // 计算并显示结果
                    sm3_hash((const uint8_t*)input, len, hash);
                    printf("----------------------------------------\n");
                    printf("输入字符串: %s\n", input);
                    printf("SM3哈希值: ");
                    int i;
                    for (i = 0; i < 32; i++) {
                        printf("%02x", hash[i]);
                    }
                    printf("\n----------------------------------------\n\n");
                }
                break;
                
            case 2:
                // 执行5次比特翻转雪崩效应测试
                test_avalanche_effect();
                break;
                
            case 3:
                // 执行碰撞测试
                test_collision();
                break;
                
            case 4:
                printf("\n========================================\n");
                printf("感谢使用SM3哈希算法演示程序，再见!\n");
                printf("========================================\n");
                break;
                
            default:
                printf("错误: 无效选择，请输入1-4之间的数字\n\n");
        }
    } while (choice != 4);

    return 0;
}
