# Charon — paper artefact

`Charon: Stratified Priority Sampling for Differentiated Per-Flow Measurement in High-Speed Networks`

Tofino-1 deployment of charon with **k = 3 rows, N = 8192 buckets per row**.
Tested on BF-SDE 9.9.1.

## Set the SDE environment
```bash
export SDE=/path/to/bf-sde-9.9.1
export SDE_INSTALL=$SDE/install
```

## Compile the P4 implementation
```bash
$SDE_INSTALL/bin/bf-p4c --std p4-16 --target tofino --arch tna \
    -o build/charon-k3-loop-artefect \
    charon-k3-loop-artefect.p4
```

## Run bf_switchd
Patch the `<REPO>` placeholder in `charon-k3-loop-artefect.conf` with the
absolute path to this directory, then launch:
```bash
sed -i "s|<REPO>|$(pwd)|g" charon-k3-loop-artefect.conf

sudo -E $SDE_INSTALL/bin/bf_switchd \
    --install-dir $SDE_INSTALL \
    --conf-file   $(pwd)/charon-k3-loop-artefect.conf \
    --status-port 7777 --background --init-mode=cold
```

## Port mapping

The P4 hard-codes two Tofino **Dev_Port** values (`D_P = 8` and `D_P = 16`) and
a fixed, symmetric egress behaviour:

  * a packet arriving on `D_P = 16` is forwarded out `D_P = 8`;
  * a packet arriving on `D_P = 8`  is forwarded out `D_P = 16`;
  * any other ingress port is dropped.

Map your switch's two physical front-panel cages to these Dev_Ports — query the
mapping once after first power-on with `bfshell> pm port-info <conn_id>/<lane>`.

Inject IPv4 traffic on `D_P = 16`; every packet is forwarded out `D_P = 8`
(charon updates its sketch on the side; forwarding is unconditional).
