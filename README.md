# utun

## Build

```
git submodule update --init
make
```

## Configuration

### UDP

```
Transport = udp
Psk = <64 hex characters>
ListenPort = 51820
TunName = utun0
Address = 10.0.0.1/24
Address = fd00::1/64
UnderlayMTU = 1500
Peer = 203.0.113.1:51820
Keepalive = 25
```

### ICMP

#### Server

```
Transport = icmp
Psk = <64 hex characters>
TunName = utun0
Address = 10.0.0.1/24
Address = fd00::1/64
UnderlayMTU = 1500
```

#### Client

```
Transport = icmp
Psk = <64 hex characters>
TunName = utun0
Address = 10.0.0.2/24
Address = fd00::2/64
UnderlayMTU = 1500
Peer = 203.0.113.1
Keepalive = 25
```

## Run

```
./utun /etc/utun.conf
```
