#define _GNU_SOURCE
#include <stdlib.h> // exit
#include <stdio.h> // printf
#include <fcntl.h>  // open
#include <string.h> // strcpy
#include <sys/ioctl.h> // ifreq
#include <net/if.h> //ifreq
#include <linux/if_tun.h> // IFF_TUN
#include <unistd.h> // read
#include <linux/ip.h>
#include <arpa/inet.h>

int main(void){

    int tun_fd = open("/dev/net/tun", O_RDWR);
    if(tun_fd < 0){
        perror("tun fd error");
        exit(EXIT_FAILURE);
    }

    struct ifreq interface_request;
    strcpy(interface_request.ifr_ifrn.ifrn_name, "tun0");
    interface_request.ifr_ifru.ifru_flags = IFF_TUN | IFF_NO_PI;

    if(ioctl(tun_fd, TUNSETIFF, &interface_request) < 0){
        perror("ioctl error");
        exit(EXIT_FAILURE);
    } 
    
    // system("ip addr del ::1/128 dev tun0 2>/dev/null");
    system("ip addr add 10.0.0.1/24 dev tun0");
    system("ip link set tun0 up");
    
    char buffer[2000];
    while(1){
    
        ssize_t n = read(tun_fd, buffer, sizeof(buffer));
        if(n < 0){
            perror("read error");
            exit(EXIT_FAILURE);
        }
        
        struct iphdr *ip = (struct iphdr*) buffer;
        printf("Куда летит пакет: %s\n", inet_ntoa(*(struct in_addr*)&ip->daddr));
        printf("Откуда: %s\n", inet_ntoa(*(struct in_addr*)&ip->saddr));
        printf("Протокол: %d\n", ip->protocol);
        printf("version: %d\n", ip->version);

        if(ip->protocol == 1){
            uint32_t temp = ip->saddr;
            ip->saddr = ip->daddr;
            ip->daddr = temp;
            write(tun_fd, buffer, n);
            printf("Ответ отправлен обратно\n");
        }
    }
    
    
    for(;;);
    exit(EXIT_SUCCESS);
}