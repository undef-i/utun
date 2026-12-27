# utun

## Build

```
git submodule update --init
make
```

## Configuration

```
Psk = 64 hex characters
ListenPort = 51820
TunName = utun0
Address = 10.0.0.1/24
Address = fd00::1/64
UnderlayMTU = 1500
Peer = 203.0.113.1:51820
Keepalive = 25
```

## Run

```
./utun /etc/utun.conf
```
