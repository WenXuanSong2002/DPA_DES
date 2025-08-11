import numpy as np
import time
import matplotlib.pyplot as plt
import secrets
import DES

IP_Table = np.array([
57,49,41,33,25,17,9,1,
59,51,43,35,27,19,11,3,
61,53,45,37,29,21,13,5,
63,55,47,39,31,23,15,7,
56,48,40,32,24,16,8,0,
58,50,42,34,26,18,10,2,
60,52,44,36,28,20,12,4,
62,54,46,38,30,22,14,6
], dtype=np.uint8)  
E_Table = np.array([
31, 0, 1, 2, 3, 4,
3, 4, 5, 6, 7, 8,
7, 8, 9, 10, 11, 12,
11, 12, 13, 14, 15, 16,
15, 16, 17, 18, 19, 20,
19, 20, 21, 22, 23, 24,
23, 24, 25, 26, 27, 28,
27, 28, 29, 30, 31, 0
], dtype=np.uint8)  
Sbox = np.array([
    #S0
    [
        [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],
        [0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],
        [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],
        [15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]
    ],
    #S1
    [
        [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],
        [3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],
        [0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],
        [13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]
    ],
    #S2
    [
        [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],
        [13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],
        [13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],
        [1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]
    ],
    #S3
    [
        [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],
        [13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],
        [10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],
        [3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]
    ],
    #S4
    [
        [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],
        [14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],
        [4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],
        [11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]
    ],
    #S5
    [
        [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],
        [10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],
        [9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],
        [4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]
    ],
    #S6
    [
        [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],
        [13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],
        [1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],
        [6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]
    ],
    #S7
    [
        [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],
        [1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],
        [7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],
        [2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
    ],
    ], dtype=np.uint8)
PC_1 = np.array([
56,48,40,32,24,16,8,
0,57,49,41,33,25,17,
9,1,58,50,42,34,26,
18,10,2,59,51,43,35,
62,54,46,38,30,22,14,
6,61,53,45,37,29,21,
13,5,60,52,44,36,28,
20,12,4,27,19,11,3
], dtype=np.uint8)  
PC_2 = np.array([
13,16,10,23,0,4,2,27,
14,5,20,9,22,18,11,3,
25,7,15,6,26,19,12,1,
40,51,30,36,46,54,29,39,
50,44,32,47,43,48,38,55,
33,52,45,41,49,35,28,31
], dtype=np.uint8)  


Key_64 = int(0x133457799bbcdff1) # 正确的密钥
L = np.uint32
R = np.uint32
L_bit = np.zeros(32, dtype=np.uint8)
R_bit = np.zeros(32, dtype=np.uint8)
HD_list = list[int]()
DES_time = list()
start_time = time.time()


def to_bit(data: int, bits: int) -> np.ndarray:
    """将整数转换为二进制位的 NumPy 数组"""
    data_bits = np.zeros(bits, dtype=np.uint8)
    
    for i in range(bits):
        data_bits[i] = (data >> (bits - 1 - i)) & 1
    return data_bits 

def to_data(data_bits: np.ndarray, bits: int) -> int:
    """将二进制位的 NumPy 数组转换为整数"""
    data = 0
    for i in range(bits):
        data |= int(data_bits[i]) << (bits - 1 - i)
    return data

def ip_permutation(text: int) -> np.ndarray:
    """执行 IP 置换操作"""
    text_bit = to_bit(text, 64)
    result_bit = np.zeros(64, dtype=np.uint8)
    for i in range(64):
        result_bit[i] = text_bit[IP_Table[i]]
    return result_bit

def e_extension(text_bit: np.ndarray) -> np.ndarray:
    """执行 E 扩展操作"""
    result_bit = np.zeros(48, dtype=np.uint8)
    for i in range(48):
        result_bit[i] = text_bit[E_Table[i]]
    return result_bit

def s_substitution(temp_bit: np.ndarray, n: int) -> np.ndarray:
    """执行 S 盒置换操作"""
    result_bit = np.zeros(4, dtype=np.uint8)
    # 计算行和列
    row = (temp_bit[0] << 1) | temp_bit[5]
    col = (temp_bit[1] << 3) | (temp_bit[2] << 2) | (temp_bit[3] << 1) | temp_bit[4]
    
    # 查找 S 盒并转换为 4 位二进制
    value = Sbox[n, row, col]
    for j in range(4):
        result_bit[j] = (value >> (3 - j)) & 1
    return result_bit

def key_permutation(key: int) -> int:
    """生成 16 轮子密钥"""
    # 初始密钥转换为二进制
    key_bit = to_bit(key, 64)
    # PC-1 置换
    Key_56_bit = np.zeros(56, dtype=np.uint8)
    for i in range(56):
        Key_56_bit[i] = key_bit[PC_1[i]]
    # 拆分为 C 和 D
    C_bit = Key_56_bit[:28].copy()  
    D_bit = Key_56_bit[28:].copy()  
    # 循环左移
    C_bit = np.roll(C_bit, -1)
    D_bit = np.roll(D_bit, -1)
    # 合并 C 和 D
    CD_bit = np.concatenate([C_bit, D_bit])
    CD = to_data(CD_bit, 56)&0xFF_FFFF_FFFF_FFFF
    # PC-2 置换
    K_bit = np.zeros(48, dtype=np.uint8)
    for j in range(48):
        K_bit[j] = CD_bit[PC_2[j]]
    # 转换为整数并确保结果是48位
    K = (to_data(K_bit, 48) & ((1 << 48) - 1))

    return K

def get_after_e(plaintext: int) -> int:
    """获取e扩展后的值"""
    # 初始置换
    permuted_bit = ip_permutation(plaintext)
    # 将置换后的明文分为两组32位
    R = permuted_bit[32:]
    # E 扩展
    plaintext_e_bit = e_extension(R)
    plaintext_e = (to_data(plaintext_e_bit, 48)) & 0xFFFF_FFFF_FFFF
    return plaintext_e

def get_median(plaintext_e: int, key: int, n: int) -> tuple[int, int]:
    """获取中间值"""
    temp_1 = (plaintext_e >> (42 - n * 6)) & 0x3F
    # 与子密钥异或
    temp_yh = temp_1 ^ key
    temp_yh_bit = to_bit(temp_yh, 6)
    # S 盒置换
    temp_2_bit = s_substitution(temp_yh_bit, n)
    temp_2 = to_data(temp_2_bit, 4) & 0xF
    return temp_yh,temp_2

# 生成1000个明文并存储到列表
plaintexts_list = [int.from_bytes(secrets.token_bytes(8), 'big') for _ in range(1000)]

# 经过E扩展后的明文列表
plaintexts_e_list = [get_after_e(plaintext) for plaintext in plaintexts_list]

# 取第一轮正确的子密钥，每次取 6 bits，取8次
key_true = []
for n in range(8):
    value = (key_permutation(Key_64) >> (42 - n * 6)) & 0x3F
    key_true.append(value)

# 获取 S0-S7 盒的输入值
s_input = [[get_median(plaintext_e, key_true[n],n)[0] for plaintext_e in plaintexts_list] for n in range(8)]
# 获取 S0-S7 盒的输出值
s_output = [[get_median(plaintext_e, key_true[n],n)[1] for plaintext_e in plaintexts_list] for n in range(8)]

def hd(input:int, output:int) -> int:
    """计算汉明距离"""
    value = input ^ output
    return bin(value).count('1')

# S0-S7的功耗矩阵
power_matrix = [[hd(element_in,element_out) for element_in,element_out in zip(row1,row2)] for row1,row2 in zip(s_input,s_output)]

def assume (plaintexts_list:list[int]) -> list[list[list[int]]]:
    """求得假设结果矩阵"""
    assume_matrix = [[[0 for _ in range(1000)] for _ in range(64)] for n in range(8)]
    for n in range(8):
        for i in range(64):
            s_input = [get_median(plaintext_e, i,n)[0] for plaintext_e in plaintexts_list]
            s_output = [get_median(plaintext_e, i,n)[1] for plaintext_e in plaintexts_list]
            # 计算汉明距离并存储结果
            assume_matrix[n][i] = [hd(element_in,element_out) for element_in,element_out in zip(s_input,s_output)]

    return assume_matrix

# 生成假设结果矩阵
assume_matrix = assume(plaintexts_list)

def differential(power_matrix: list[list[int]], assume_matrix: list[list[list[int]]]) -> list[list[float]]:
    """计算差分值"""
    G0 = list[int]()
    G1 = list[int]()
    D: list[list[float]] = [[] for _ in range(8)]
    # 获取差分值列表
    for n in range(8):
        for i in range(64):
            # 将每一列以汉明距离的中间值分为两组
            for j in range(1000):
                if assume_matrix[n][i][j] < 3:
                    G0.append(j)
                else:
                    G1.append(j)
            G0_sum = 0
            G1_sum = 0
            # 根据G0中存储的索引在功耗矩阵中找到相应的值并求和
            for g0 in range(len(G0)):
                G0_sum += power_matrix[n][G0[g0]]
            # 根据G1中存储的索引在功耗矩阵中找到相应的值并求和
            for g1 in range(len(G1)):
                G1_sum += power_matrix[n][G1[g1]]
            # 计算g0和g1的平均值
            G0_avg = G0_sum / len(G0) if len(G0) > 0 else 0
            G1_avg = G1_sum / len(G1) if len(G1) > 0 else 0
            # 计算差分
            D[n].append(abs(G0_avg - G1_avg))
            # 清空G0和G1
            G0.clear()
            G1.clear()
    
    return D

differential_matrix = differential(power_matrix, assume_matrix)

max_list = [list.index(max(list)) for list in differential_matrix]

print("各S盒最大差分值对应的假设密钥索引：", max_list)

def merge_key(max_list: list[int]) -> int:
    """将最大差分值对应的假设密钥索引合并为一个整数"""
    key = 0
    for i in range(8):
        key |= (max_list[i] << (42 - i * 6))
    return key

merged_key = merge_key(max_list)

print("合并后的假设密钥：", hex(merged_key))

def show_figure():
    plt.rcParams['font.sans-serif'] = ['SimHei']  # 设置字体为黑体
    plt.rcParams['axes.unicode_minus'] = False
    
    # 创建2行4列的子图，设置整体大小
    fig, axes = plt.subplots(2, 4, figsize=(20, 10))
    fig.suptitle('各S盒功耗差分值对比', fontsize=16, y=0.95)  # 总标题
    
    # 遍历每个子图位置（2行4列）
    for row in range(2):
        for col in range(4):
            n = row * 4 + col  # 计算对应的S盒索引（0-7）
            ax = axes[row, col]  # 获取当前子图
            
            # 绘制当前S盒的差分曲线
            x = range(len(differential_matrix[n]))
            ax.plot(x, differential_matrix[n], 'b-', linewidth=1.5, 
                    marker='o', markersize=3, label=f'S{n}盒')
            
            # 设置子图标题和坐标轴标签
            ax.set_title(f'S{n}盒', fontsize=12)
            ax.set_xlabel('假设密钥', fontsize=10)
            ax.set_ylabel('功耗差分值', fontsize=10)
            
            # 添加网格和图例
            ax.grid(True, linestyle='--', alpha=0.7)
            ax.legend(fontsize=8)
    
    # 调整子图间距，避免重叠
    plt.tight_layout()
    plt.subplots_adjust(top=0.9)  # 调整顶部间距，避免总标题被遮挡
    plt.show()
    return 0


def right_shift_28(bits: np.ndarray) -> np.ndarray:
    """28位位数组右移1位（最后一位移到首位）"""
    return np.concatenate([[bits[-1]], bits[:-1]])

def recover_master_key(k1: int) -> list[int]:
    """从48位第一轮子密钥k1恢复64位主密钥"""
    candidate_key_list = list[int]()
    # 确定PC-2中未使用的56位位置（8个未知位）
    all_56_pos = set(range(56))
    pc2_used_pos = set(PC_2)
    unknown_pos = sorted(all_56_pos - pc2_used_pos)  # 8个未知位的位置
    
    # 将k1转换为48位位数组
    k1_bits = to_bit(k1, 48)
    
    # 遍历所有可能的8位未知值（0-255）
    for unknown_value in range(256):
        # 构造56位C1D1位数组
        c1d1_bits = np.zeros(56, dtype=np.uint8)
        # 填充已知位（来自k1）
        for i in range(48):
            c1d1_bits[PC_2[i]] = k1_bits[i]
        # 填充未知位
        unknown_bits = to_bit(unknown_value, 8)
        for i in range(8):
            c1d1_bits[unknown_pos[i]] = unknown_bits[i]
        
        # 拆分C1和D1，右移1位得到C0和D0
        c1 = c1d1_bits[:28]
        d1 = c1d1_bits[28:]
        c0 = right_shift_28(c1)  # 反向左移（左移的逆操作是右移）
        d0 = right_shift_28(d1)
        
        # 合并C0和D0得到56位C0D0
        c0d0_bits = np.concatenate([c0, d0])
        
        # 反向PC-1置换，构造64位主密钥（含奇偶校验位）
        master_bits = np.zeros(64, dtype=np.uint8)
        for i in range(56):
            master_bits[PC_1[i]] = c0d0_bits[i]
        
        # 计算奇偶校验位（每个字节第8位确保奇数个1）
        for byte in range(8):
            start = byte * 8
            end = start + 7  # 前7位是数据位
            parity_pos = start + 7  # 校验位位置
            bit_count = np.sum(master_bits[start:end])
            master_bits[parity_pos] = 1 if (bit_count % 2 == 0) else 0
        
        # 验证候选主密钥：生成第一轮子密钥是否与k1一致
        candidate_key = to_data(master_bits, 64)
        if key_permutation(candidate_key) == k1:
            candidate_key_list.append(candidate_key)
    
    return candidate_key_list

candidate_key_list = recover_master_key(merged_key)


print("恢复的主密钥：", [hex(candidate_key) for candidate_key in candidate_key_list])
print(len(candidate_key_list), "个候选主密钥")

plaintext = 0x0123456789ABCDEF
ciphertext = 0x85E813540F0AB405
for candidate_key in candidate_key_list:
    if DES.des_encrypt(plaintext, candidate_key) == ciphertext:
        print("正确的主密钥：", hex(candidate_key))
        break
show_figure()