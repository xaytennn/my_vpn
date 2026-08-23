#!/bin/bash

echo "=== ТЕСТ NAT ==="

# Проверка запуска
if ! pgrep -x "nat_server" > /dev/null; then
    echo "❌ NAT не запущен! Запустите: sudo ./nat"
    exit 1
fi
echo "✅ NAT запущен"

# Тесты
echo "1. Ping:"
ping -I 192.168.100.2 192.168.100.1 -c 3

echo "2. DNS:"
dig @192.168.100.1 google.com -b 192.168.100.2 +timeout=5