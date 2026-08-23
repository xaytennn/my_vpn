#include "nat.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

void nat_init(struct nat_table *table) {
    memset(table->entries, 0, sizeof(table->entries));
    table->count = 0;
}

/*
    Ищем узел по виртуальному ip и port
    Возвращаем узел, если нашли и NULL в ином случае
*/
struct nat_entry* nat_find_by_virtual(struct nat_table *table, uint32_t virtual_ip, uint16_t virtual_port){
    for(int i = 0; i < table->count; i++){
        if(table->entries[i].virtual_ip == virtual_ip && 
           table->entries[i].virtual_port == virtual_port &&
           table->entries[i].active) {
            return &table->entries[i];
        }
    }
    return NULL;
}

/*
    Ищем узел по глобальному ip и port
    Возвращаем узел, если нашли и NULL в ином случае
*/
struct nat_entry* nat_find_by_global(struct nat_table *table, uint32_t global_ip, uint16_t global_port){
    for(int i = 0; i < table->count; i++){
        if(table->entries[i].global_ip == global_ip && 
           table->entries[i].global_port == global_port &&
           table->entries[i].active) {
            return &table->entries[i];
        }
    }
    return NULL;
}

/*
    Создаем новую запись в nat-таблице
    Возвращаем NULL при ошибке
*/
struct nat_entry* nat_create_entry(struct nat_table *table, uint32_t virtual_ip, uint16_t virtual_port, uint32_t real_dest_ip, uint16_t real_dest_port){
    //Если переполнена таблица, то проверим, есть ли старые записи и удалим
    if(table->count >= NAT_TABLE_SIZE) {
        nat_cleanup(table, TIMEOUT);
        if(table->count >= NAT_TABLE_SIZE) {
            return NULL;
        }
    }
    
    struct nat_entry *entry = &table->entries[table->count];
    entry->virtual_ip = virtual_ip;
    entry->virtual_port = virtual_port;
    entry->global_ip = inet_addr(GLOBAL_IP);
    entry->global_port = htons(12345 + table->count);

    entry->real_dest_ip = real_dest_ip;
    entry->real_dest_port = real_dest_port;

    entry->active = 1;
    entry->last_used = time(NULL);
    table->count++;
    
    char virt_str[16], global_str[16], real_str[16];
    strcpy(virt_str, inet_ntoa(*(struct in_addr*)&entry->virtual_ip));
    strcpy(global_str, inet_ntoa(*(struct in_addr*)&entry->global_ip));
    strcpy(real_str, inet_ntoa(*(struct in_addr*)&entry->real_dest_ip));

printf("NAT: Создана запись %d: вирт %s:%d -> глоб %s:%d -> реал %s:%d\n",
       table->count - 1,
       virt_str, ntohs(entry->virtual_port),
       global_str, ntohs(entry->global_port),
       real_str, ntohs(entry->real_dest_port));
       
    return entry;
}

/*
    Удаляем запись из nat-таблицы
*/
void nat_remove_entry(struct nat_entry *entry){
    if(entry) {
        entry->active = 0;
        printf("NAT: Удалена запись для виртуального адреса %s:%d\n",
               inet_ntoa(*(struct in_addr*)&entry->virtual_ip),
               ntohs(entry->virtual_port));
    }
}

/*
    Очищаем nat-таблицу от неиспользуемых timeout_seconds записей
*/
void nat_cleanup(struct nat_table *table, time_t timeout_seconds){
    time_t now = time(NULL);
    int removed = 0;
    
    for(int i = 0; i < table->count; i++) {
        if(table->entries[i].active && 
           (now - table->entries[i].last_used) > timeout_seconds){
            table->entries[i].active = 0;
            removed++;
        }
    }
    
    if(removed > 0){
        printf("NAT: Очищено %d старых записей\n", removed);
    }
}

/*
    Получаем глобальный ip
*/
uint32_t nat_get_global_ip() {
    return inet_addr(GLOBAL_IP);
}

/*
    Проверка на то, что получили dns-запрос (порт 53)
*/
int nat_is_dns_request(uint32_t dest_ip, uint16_t dest_port){
    return (dest_ip == inet_addr(VIRTUAL_IP) && dest_port == htons(53));
}

uint32_t nat_get_dns_server() {
    return inet_addr(DNS_SERVER);
}