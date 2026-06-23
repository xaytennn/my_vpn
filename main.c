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
#include <linux/udp.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#define UDP 17
#define ICMP 1

// IP checksum
uint16_t ip_checksum(unsigned short *buffer, int size) {
    unsigned long sum = 0;
    while (size > 1) {
        sum += *buffer++;
        size -= 2;
    }
    if (size) sum += *(unsigned char*)buffer;
    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return (uint16_t)(~sum);
}

// UDP checksum
uint16_t udp_checksum(struct iphdr *ip, struct udphdr *udp, int udp_len) {
    unsigned long sum = 0;
    unsigned short *ptr;
    int i;
    
    // Псевдозаголовок
    sum += (ip->saddr >> 16) & 0xffff;
    sum += ip->saddr & 0xffff;
    sum += (ip->daddr >> 16) & 0xffff;
    sum += ip->daddr & 0xffff;
    sum += htons(IPPROTO_UDP);
    sum += htons(udp_len);
    
    // UDP-заголовок + данные
    ptr = (unsigned short*)udp;
    for (i = 0; i < udp_len / 2; i++) {
        sum += *ptr++;
    }
    if (udp_len & 1) {
        sum += *(unsigned char*)ptr;
    }
    
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    
    return (uint16_t)(~sum);
}


struct nat_header{
    uint32_t virtual_ip;
    uint16_t virtual_port;
    uint32_t global_ip;
    uint16_t global_port;
    uint16_t active;
};

int main(void){
    struct nat_header simple_nat = {0};
    int sockfd = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
    if(sockfd < 0){
        perror("socket problem");
        exit(EXIT_FAILURE);
    }
    int flag = 1;

    // Говорим ядру опцией IP_HDRINCL, что сами заполним заголовок IP
    if(setsockopt(sockfd, IPPROTO_IP, IP_HDRINCL, &flag, sizeof(flag)) < 0){
        perror("setsockopt problem");
        exit(EXIT_FAILURE);
    }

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
    char read_buffer[2000] = {0}; 
    while(1){
    
        ssize_t n = read(tun_fd, buffer, sizeof(buffer));
        if(n < 0){
            perror("read error");
            exit(EXIT_FAILURE);
        }
        
        struct iphdr *ip = (struct iphdr*) buffer;
        struct udphdr *udp = (struct udphdr*)(buffer + sizeof(struct iphdr));

        printf("Куда летит пакет: %s:%d\n", inet_ntoa(*(struct in_addr*)&ip->daddr), ntohs(udp->dest));
        printf("Откуда: %s:%d\n", inet_ntoa(*(struct in_addr*)&ip->saddr), ntohs(udp->source));
        printf("Протокол: %d\n", ip->protocol);
        printf("version: %d\n", ip->version);
        

        if(ip->protocol == ICMP){
            uint32_t temp = ip->saddr;
            ip->saddr = ip->daddr;
            ip->daddr = temp;
            write(tun_fd, buffer, n);
            printf("Ответ отправлен обратно\n");
        }

        else if(ip->protocol == UDP){
            char packet_buffer[2000];
            struct sockaddr_in destination = {
                .sin_family = AF_INET,
                .sin_port = udp->dest,
                .sin_addr.s_addr = ip->daddr
            };

            simple_nat.virtual_ip = ip->saddr;
            simple_nat.virtual_port = udp->source;
            simple_nat.global_ip = inet_addr("172.31.23.166");
            simple_nat.global_port = htons(12345);
            simple_nat.active = 1;

            ip->saddr = simple_nat.global_ip;
            udp->source = simple_nat.global_port;
            ip->check = 0;
            ip->tot_len = htons(n);
            ip->check = ip_checksum((unsigned short*)ip, sizeof(struct iphdr));
            udp->check = 0;
            udp->check = udp_checksum(ip, udp, n - sizeof(struct iphdr));
            memcpy(packet_buffer, buffer, n); 

            if(sendto(sockfd, packet_buffer, n, 0, (struct sockaddr*)&destination, sizeof(destination)) < 0){
                perror("send problem");
                close(sockfd);
                exit(EXIT_FAILURE);        
            }
            printf("Пакет отправлен\n");
        
        }
    }
    
    
    for(;;);
    close(sockfd);
    exit(EXIT_SUCCESS);
}