/*
 * Tests how an axellio device takes packets from the shared memory rings and
 * gives the buffers back. It plays pxrecv itself, so it needs the shared memory
 * key for itself. Run it in an IPC namespace of its own:
 *
 *   unshare --user --map-root-user --ipc ./axellioringtest
 */
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <unistd.h>

#include <pcap/pcap.h>

#include "axrecvRingSharedMem.h"

#define PACKET_LENGTH 100

static struct axrecvRing *ring;
static int failures;

#define CHECK(Condition) \
    do { \
        if (!(Condition)) { \
            printf("  FAILED line %d: %s (Get %lu, Put %lu)\n", __LINE__, \
              #Condition, (unsigned long)ring->Get, (unsigned long)ring->Put); \
            failures++; \
        } \
    } while (0)

/* Put a buffer with packets whose bytes are all Fill, Fill+1, ... */
static void
put_buffer( int Packets, uint8_t Fill ) {
    struct axrecvRingBuf *pBuf = &ring->Data[ ring->Put % AXRECV_NUM_BUFFERS ];
    uint32_t offset = 0;
    int i;

    for (i = 0; i < Packets; i++) {
        uint32_t header[4] = { 1700000000, i, PACKET_LENGTH, PACKET_LENGTH };
        memcpy( &pBuf->Buf[offset], header, sizeof(header) );
        memset( &pBuf->Buf[offset + sizeof(header)], Fill + i, PACKET_LENGTH );
        offset += sizeof(header) + PACKET_LENGTH;
    }
    pBuf->Length = offset;
    ring->Put++;
}

static pcap_t *
start( void ) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *p;

    p = pcap_open_live( "axellio:0", 65535, 1, 20, errbuf );
    if (p == NULL) {
        fprintf( stderr, "pcap_open_live: %s\n", errbuf );
        exit( 1 );
    }
    return( p );
}

static void
reset( const char *PName ) {
    printf( "%s\n", PName );
    ring->Put = ring->Get = ring->GetSegmentOffset = ring->GetPackets = 0;
}

static int
all_bytes( const u_char *PData, uint8_t Value ) {
    int i;

    for (i = 0; i < PACKET_LENGTH; i++) {
        if (PData[i] != Value) return( 0 );
    }
    return( 1 );
}

int
main( void ) {
    struct axrecvSharedMemory *shm;
    struct pcap_pkthdr *pHeader;
    const u_char *pData;
    struct pollfd fds;
    pcap_t *p;
    int id, i;

    id = shmget( AXRECV_SHMKEY, sizeof(struct axrecvSharedMemory),
      IPC_CREAT | IPC_EXCL | S_IRUSR | S_IWUSR );
    if (id < 0) {
        perror( "shmget (is pxrecv running? see the top of this file)" );
        return( 2 );
    }
    shm = (struct axrecvSharedMemory *)shmat( id, NULL, 0 );
    if (shm == (void *)-1) {
        perror( "shmat" );
        (void)shmctl( id, IPC_RMID, NULL );
        return( 2 );
    }
    shm->recvSharedMemory.directory.num_ringsets = 1;
    shm->header.HeaderVersion = AX_SHARED_MEM_LATEST_VERSION;
    shm->header.DataVersion = AXRECV_RING_DATA_VERSION;
    shm->header.Magic = AX_SHARED_MEM_MAGIC;
    ring = &shm->recvSharedMemory.ringsets[0].Ring[0];

    reset( "a packet stays valid until the next call" );
    p = start();
    put_buffer( 2, 10 );
    put_buffer( 1, 20 );
    CHECK( pcap_next_ex( p, &pHeader, &pData ) == 1 && all_bytes( pData, 10 ) );
    CHECK( pcap_next_ex( p, &pHeader, &pData ) == 1 && all_bytes( pData, 11 ) );
    CHECK( ring->Get == 0 );
    CHECK( pcap_next_ex( p, &pHeader, &pData ) == 1 && all_bytes( pData, 20 ) );
    CHECK( ring->Get == 1 );

    puts( "the ring becomes empty when the caller comes back" );
    CHECK( pcap_next_ex( p, &pHeader, &pData ) == 0 );
    CHECK( ring->Get == ring->Put && ring->GetSegmentOffset == 0 );
    CHECK( ring->GetPackets == 3 );

    puts( "all the way round the ring" );
    for (i = 0; i < 1000; i++) {
        put_buffer( 1, i );
        CHECK( pcap_next_ex( p, &pHeader, &pData ) == 1 && all_bytes( pData, i ) );
    }

    puts( "closing gives the last buffer back" );
    CHECK( ring->Get == ring->Put - 1 );
    pcap_close( p );
    CHECK( ring->Get == ring->Put );

    reset( "a reader that died after its last packet" );
    put_buffer( 2, 30 );
    put_buffer( 1, 40 );
    ring->GetSegmentOffset = ring->Data[0].Length;
    p = start();
    CHECK( pcap_next_ex( p, &pHeader, &pData ) == 1 && all_bytes( pData, 40 ) );
    CHECK( pcap_next_ex( p, &pHeader, &pData ) == 0 );
    CHECK( ring->Get == ring->Put );

    puts( "the selectable fd" );
    fds.fd = pcap_get_selectable_fd( p );
    fds.events = POLLIN;
    CHECK( fds.fd >= 0 && poll( &fds, 1, 50 ) == 0 );
    for (i = 0; i < 50; i++) {
        int packets = 0, r;

        put_buffer( 3, i );
        CHECK( poll( &fds, 1, 1000 ) == 1 );
        while ((r = pcap_next_ex( p, &pHeader, &pData )) == 1) packets++;
        CHECK( r == 0 && packets == 3 && ring->Get == ring->Put );
        CHECK( poll( &fds, 1, 5 ) == 0 );
    }
    pcap_close( p );

    (void)shmdt( shm );
    (void)shmctl( id, IPC_RMID, NULL );
    printf( failures ? "%d checks failed\n" : "all passed\n", failures );
    return( failures != 0 );
}
