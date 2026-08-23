#ifndef NAT_H
#define NAT_H

#include <stdint.h>
#include <time.h>

#define NAT_TABLE_SIZE 100
#define TIMEOUT 60
#define GLOBAL_IP "172.31.23.166"
#define DNS_SERVER "8.8.8.8"
#define VIRTUAL_IP "192.168.100.1"

// Структура записи NAT
struct nat_entry{
    uint32_t virtual_ip;
    uint16_t virtual_port;
    uint32_t global_ip;
    uint16_t global_port;
    uint32_t real_dest_ip;    // Реальный IP назначения (например, 8.8.8.8)
    uint16_t real_dest_port;  // Реальный порт назначения
    time_t last_used;
    uint16_t active;
};

// Структура таблицы NAT
struct nat_table{
    struct nat_entry entries[NAT_TABLE_SIZE];
    int count;
};

// Инициализация таблицы NAT
void nat_init(struct nat_table *table);

// Поиск записи по виртуальному IP:порту
struct nat_entry* nat_find_by_virtual(struct nat_table *table, uint32_t virtual_ip, uint16_t virtual_port);

// Поиск записи по глобальному IP:порту
struct nat_entry* nat_find_by_global(struct nat_table *table, uint32_t global_ip, uint16_t global_port);

// Создание новой записи NAT
struct nat_entry* nat_create_entry(struct nat_table *table, uint32_t virtual_ip, uint16_t virtual_port, uint32_t real_dest_ip, uint16_t real_dest_port);

// Удаление записи NAT (помечаем как неактивную)
void nat_remove_entry(struct nat_entry *entry);

// Очистка старых записей (по таймауту)
void nat_cleanup(struct nat_table *table, time_t timeout_seconds);

// Получение глобального IP
uint32_t nat_get_global_ip(void);

// Проверка, является ли запрос DNS
int nat_is_dns_request(uint32_t dest_ip, uint16_t dest_port);

// Получение реального DNS сервера
uint32_t nat_get_dns_server(void);

#endif