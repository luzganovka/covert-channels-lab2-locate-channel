import numpy as np
import matplotlib.pyplot as plt
from scapy.all import rdpcap

def main():
    pcap_file = '12.pcapng'
    try:
        packets = rdpcap(pcap_file)
    except FileNotFoundError:
        print(f"Файл {pcap_file} не найден.")
        return

    # Обрезка трафика (с 100-го пакета до конца)
    # Индексация с 0, поэтому 100-й пакет это индекс 99, но обычно имеют в виду срез [100:]
    start_index = 100
    if len(packets) <= start_index:
        print("В дампе меньше 100 пакетов.")
        return
        
    filtered_packets = packets[start_index:]

    # Извлечение временных меток
    timestamps = [float(pkt.time) for pkt in filtered_packets if hasattr(pkt, 'time')]
    
    if len(timestamps) < 2:
        print("Недостаточно пакетов для анализа после обрезки.")
        return

    # Расчет межпакетных интервалов
    ipi = np.diff(timestamps)

    # Построение гистограммы
    plt.figure(figsize=(10, 6))
    n, bins, patches = plt.hist(ipi, bins=50, color='green', alpha=0.7, edgecolor='black')
    plt.title(f'Гистограмма межпакетных интервалов (Пакеты {start_index}-End)')
    plt.xlabel('Время (сек)')
    plt.ylabel('Количество пакетов')
    plt.grid(axis='y', alpha=0.75)
    plt.savefig('task2_histogram.png')
    plt.show()

    # Расчет вероятности
    c_max = np.max(n)
    mu = np.mean(ipi)
    
    mu_bin_index = np.digitize([mu], bins) - 1
    if mu_bin_index[0] < 0: mu_bin_index[0] = 0
    if mu_bin_index[0] >= len(n): mu_bin_index[0] = len(n) - 1
    
    c_mu = n[mu_bin_index[0]]

    if c_max > 0:
        probability = 1 - (c_mu / c_max)
    else:
        probability = 0

    print(f"Анализируемых пакетов: {len(filtered_packets)}")
    print(f"Средний интервал (mu): {mu:.6f} сек")
    print(f"C_max: {c_max}")
    print(f"C_mu: {c_mu}")
    print(f"Вероятность наличия скрытого канала (P): {probability:.4f}")
    
    if probability > 0.5:
        print("Вывод: Высокая вероятность наличия скрытого канала на этом участке.")
    else:
        print("Вывод: Скрытый канал маловероятен.")

if __name__ == "__main__":
    main()