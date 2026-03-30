import numpy as np
from scapy.all import rdpcap

def decode_bits_to_text(bits):
    """
    Преобразует массив битов в строку текста (UTF-8/ASCII).
    Предполагается, что биты идут подряд, по 8 бит на символ.
    """
    bytes= ""
    text = ""
    # Проходим по битам шагами по 8
    for i in range(0, len(bits) - 7, 8):
        byte_bits = bits[i:i+8]
        
        # Собираем байт из битов (первый бит - старший)
        byte_val = 0
        for bit in byte_bits:
            byte_val = (byte_val << 1) | bit
        # bytes+=byte_val

        # Пробуем интерпретировать как символ
        try:
            char = chr(byte_val)
            # Добавляем только печатные символы, чтобы не выводить мусор
            if char.isprintable() or char in ['\n', '\r', '\t']:
                text += char
            else:
                text += '.' # Заменяем непечатные на точку
        except:
            text += '?'
            
    return text

def main():
    pcap_file = '12.pcapng'  # Убедитесь, что файл называется так
    
    print(f"[*] Загрузка файла {pcap_file}...")
    try:
        packets = rdpcap(pcap_file)
    except FileNotFoundError:
        print(f"[!] Ошибка: Файл {pcap_file} не найден.")
        return

    # Задание 2 указало, что сообщение начинается с 100-го пакета
    start_index = 99
    if len(packets) <= start_index:
        print(f"[!] Ошибка: В дампе меньше {start_index} пакетов.")
        return
    
    target_packets = packets[start_index:]
    print(f"[*] Анализируем {len(target_packets)} пакетов (с {start_index}-го)...")

    # 1. Получаем временные метки
    timestamps = [float(pkt.time) for pkt in target_packets if hasattr(pkt, 'time')]
    
    # 2. Считаем межпакетные интервалы (IPI)
    ipi = np.diff(timestamps)
    
    if len(ipi) == 0:
        print("[!] Не удалось вычислить интервалы.")
        return

    # 3. Определяем порог разделения 0 и 1
    # Логика: если интервал меньше среднего -> 0, если больше -> 1
    threshold = np.mean(ipi)
    print(f"[*] Средний интервал (порог): {threshold:.6f} сек")

    # 4. Кодируем интервалы в биты
    # Меньший интервал = 0, Больший интервал = 1
    bits = [0 if x < threshold else 1 for x in ipi]
    print(f"[*] Получено бит: {len(bits)}")
    print(''.join([str(b) for b in bits]))

    # 5. Декодируем биты в текст
    message = decode_bits_to_text(bits)
    
    print("\n" + "="*40)
    print("РЕЗУЛЬТАТ ДЕКОДИРОВАНИЯ:")
    print("="*40)
    print(message)
    print("="*40)

if __name__ == "__main__":
    main()