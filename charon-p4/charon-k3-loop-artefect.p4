/*
 * Charon: Stratified Priority Sampling for Differentiated Per-Flow Measurement
 *         in High-Speed Networks
 *
 * Configuration: k = 3 rows, N = 8192 buckets per row (24576 cells total)
 * Target: Tofino-1 (BF-SDE 9.9.1, bf-p4c 9.9.1)
 */

#include <core.p4>
#include <tna.p4>

const bit<16> ETHERTYPE_IPV4 = 0x0800;

const bit<8> OUTCOME_MISS      = 0;
const bit<8> OUTCOME_WRITE     = 1;
const bit<8> OUTCOME_MAYBE_HIT = 2;
const bit<8> OUTCOME_SRC_MATCH = 3;
const bit<8> OUTCOME_HIT       = 4;

const bit<32> NUM_BUCKETS = 8192;
const bit<16> COUNT_MAX   = 0xFFFF;

const bit<32> HASH_SALT_R0 = 32w0x12345678;
const bit<32> HASH_SALT_R1 = 32w0x9ABCDEF0;
const bit<32> HASH_SALT_R2 = 32w0xFEDCBA98;

header ethernet_h {
    bit<48> dst_addr;
    bit<48> src_addr;
    bit<16> ether_type;
}

header ipv4_h {
    bit<4>  version;
    bit<4>  ihl;
    bit<8>  diffserv;
    bit<16> total_len;
    bit<16> identification;
    bit<3>  flags;
    bit<13> frag_offset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> hdr_checksum;
    bit<32> src_addr;
    bit<32> dst_addr;
}

struct headers_t {
    ethernet_h ethernet;
    ipv4_h     ipv4;
}

struct ig_metadata_t {
    bit<8>  priority;
    bit<8>  priority_plus_one;
    bit<8>  p_max_local;
    bit<13> bucket_idx_r0;
    bit<13> bucket_idx_r1;
    bit<13> bucket_idx_r2;
    bit<32> rng;
    bit<8>  rng_byte;
    bit<8>  threshold8;
    bit<8>  admit_sat;
    bit<8>  admit;
    bit<8>  outcome_priority_r0;
    bit<8>  outcome_src_r0;
    bit<8>  outcome_dst_r0;
    bit<16> cell_count_old_r0;
    bit<8>  outcome_priority_r1;
    bit<8>  outcome_src_r1;
    bit<8>  outcome_dst_r1;
    bit<16> cell_count_old_r1;
    bit<8>  outcome_priority_r2;
    bit<8>  outcome_src_r2;
    bit<8>  outcome_dst_r2;
    bit<16> cell_count_old_r2;
}

struct eg_metadata_t {}

parser SwitchIngressParser(packet_in pkt,
                           out headers_t hdr,
                           out ig_metadata_t meta,
                           out ingress_intrinsic_metadata_t ig_intr_md) {
    state start {
        pkt.extract(ig_intr_md);
        pkt.advance(PORT_METADATA_SIZE);
        transition parse_ethernet;
    }
    state parse_ethernet {
        pkt.extract(hdr.ethernet);
        transition select(hdr.ethernet.ether_type) {
            ETHERTYPE_IPV4 : parse_ipv4;
            default        : accept;
        }
    }
    state parse_ipv4 {
        pkt.extract(hdr.ipv4);
        transition accept;
    }
}

control SwitchIngressDeparser(packet_out pkt,
                              inout headers_t hdr,
                              in ig_metadata_t meta,
                              in ingress_intrinsic_metadata_for_deparser_t ig_dprsr_md) {
    apply { pkt.emit(hdr); }
}

control SwitchIngress(inout headers_t hdr,
                      inout ig_metadata_t meta,
                      in    ingress_intrinsic_metadata_t              ig_intr_md,
                      in    ingress_intrinsic_metadata_from_parser_t  ig_prsr_md,
                      inout ingress_intrinsic_metadata_for_deparser_t ig_dprsr_md,
                      inout ingress_intrinsic_metadata_for_tm_t       ig_tm_md) {

    Hash<bit<13>>(HashAlgorithm_t.CRC32) bucket_hash_r0;
    Hash<bit<13>>(HashAlgorithm_t.CRC32) bucket_hash_r1;
    Hash<bit<13>>(HashAlgorithm_t.CRC32) bucket_hash_r2;

    action compute_bucket_r0() {
        meta.bucket_idx_r0 = bucket_hash_r0.get(
            { hdr.ipv4.src_addr, hdr.ipv4.dst_addr, HASH_SALT_R0 });
    }
    action compute_bucket_r1() {
        meta.bucket_idx_r1 = bucket_hash_r1.get(
            { hdr.ipv4.src_addr, hdr.ipv4.dst_addr, HASH_SALT_R1 });
    }
    action compute_bucket_r2() {
        meta.bucket_idx_r2 = bucket_hash_r2.get(
            { hdr.ipv4.src_addr, hdr.ipv4.dst_addr, HASH_SALT_R2 });
    }

    Register<bit<8>, bit<1>>(1, 0) reg_p_max;
    RegisterAction<bit<8>, bit<1>, bit<8>>(reg_p_max) ra_p_max_update = {
        void apply(inout bit<8> stored, out bit<8> rv) {
            if (meta.priority > stored) {
                stored = meta.priority;
            }
            rv = stored;
        }
    };

    action get_rng() { meta.rng_byte = ig_intr_md.ingress_mac_tstamp[7:0]; }

    action set_threshold8(bit<8> th8) {
        meta.threshold8 = th8;
        meta.admit_sat  = th8 |-| meta.rng_byte;
    }

    table tbl_threshold {
        key = {
            meta.priority    : exact;
            meta.p_max_local : exact;
        }
        actions = { set_threshold8; }
        const default_action = set_threshold8(8w0xFF);
        const entries = {
            (8w0, 8w0) : set_threshold8(8w0xFF);
            (8w0, 8w1) : set_threshold8(8w0x80);
            (8w1, 8w1) : set_threshold8(8w0xFF);
            (8w0, 8w2) : set_threshold8(8w0x55);
            (8w1, 8w2) : set_threshold8(8w0xAA);
            (8w2, 8w2) : set_threshold8(8w0xFF);
            (8w0, 8w3) : set_threshold8(8w0x40);
            (8w1, 8w3) : set_threshold8(8w0x80);
            (8w2, 8w3) : set_threshold8(8w0xC0);
            (8w3, 8w3) : set_threshold8(8w0xFF);
            (8w0, 8w4) : set_threshold8(8w0x33);
            (8w1, 8w4) : set_threshold8(8w0x66);
            (8w2, 8w4) : set_threshold8(8w0x99);
            (8w3, 8w4) : set_threshold8(8w0xCC);
            (8w4, 8w4) : set_threshold8(8w0xFF);
            (8w0, 8w5) : set_threshold8(8w0x2A);
            (8w1, 8w5) : set_threshold8(8w0x55);
            (8w2, 8w5) : set_threshold8(8w0x80);
            (8w3, 8w5) : set_threshold8(8w0xAA);
            (8w4, 8w5) : set_threshold8(8w0xD5);
            (8w5, 8w5) : set_threshold8(8w0xFF);
            (8w0, 8w6) : set_threshold8(8w0x24);
            (8w1, 8w6) : set_threshold8(8w0x49);
            (8w2, 8w6) : set_threshold8(8w0x6D);
            (8w3, 8w6) : set_threshold8(8w0x92);
            (8w4, 8w6) : set_threshold8(8w0xB6);
            (8w5, 8w6) : set_threshold8(8w0xDB);
            (8w6, 8w6) : set_threshold8(8w0xFF);
            (8w0, 8w7) : set_threshold8(8w0x20);
            (8w1, 8w7) : set_threshold8(8w0x40);
            (8w2, 8w7) : set_threshold8(8w0x60);
            (8w3, 8w7) : set_threshold8(8w0x80);
            (8w4, 8w7) : set_threshold8(8w0xA0);
            (8w5, 8w7) : set_threshold8(8w0xC0);
            (8w6, 8w7) : set_threshold8(8w0xE0);
            (8w7, 8w7) : set_threshold8(8w0xFF);
        }
        size = 64;
    }

    Register<bit<8>, bit<13>>(NUM_BUCKETS, 0) reg_cell_priority_r0;
    RegisterAction<bit<8>, bit<13>, bit<8>>(reg_cell_priority_r0) ra_cell_priority_r0 = {
        void apply(inout bit<8> stored, out bit<8> rv) {
            if (stored < meta.priority_plus_one) {
                stored = meta.priority_plus_one;
                rv = OUTCOME_WRITE;
            } else if (stored == meta.priority_plus_one) {
                rv = OUTCOME_MAYBE_HIT;
            } else {
                rv = OUTCOME_MISS;
            }
        }
    };
    Register<bit<32>, bit<13>>(NUM_BUCKETS, 0) reg_cell_src_r0;
    RegisterAction<bit<32>, bit<13>, bit<8>>(reg_cell_src_r0) ra_cell_src_r0 = {
        void apply(inout bit<32> stored, out bit<8> rv) {
            if (meta.outcome_priority_r0 == OUTCOME_WRITE) {
                stored = hdr.ipv4.src_addr;
                rv = OUTCOME_WRITE;
            } else if (stored == hdr.ipv4.src_addr) {
                rv = OUTCOME_SRC_MATCH;
            } else {
                rv = OUTCOME_MISS;
            }
        }
    };
    Register<bit<32>, bit<13>>(NUM_BUCKETS, 0) reg_cell_dst_r0;
    RegisterAction<bit<32>, bit<13>, bit<8>>(reg_cell_dst_r0) ra_cell_dst_r0 = {
        void apply(inout bit<32> stored, out bit<8> rv) {
            if (meta.outcome_src_r0 == OUTCOME_WRITE) {
                stored = hdr.ipv4.dst_addr;
                rv = OUTCOME_WRITE;
            } else if (stored == hdr.ipv4.dst_addr) {
                rv = OUTCOME_HIT;
            } else {
                rv = OUTCOME_MISS;
            }
        }
    };
    Register<bit<16>, bit<13>>(NUM_BUCKETS, 0) reg_cell_count_r0;
    RegisterAction<bit<16>, bit<13>, bit<16>>(reg_cell_count_r0) ra_cell_count_r0 = {
        void apply(inout bit<16> stored, out bit<16> rv) {
            rv = stored;
            stored = stored |+| 16w1;
        }
    };
    Register<bit<16>, bit<13>>(NUM_BUCKETS, 0) reg_cell_count_base_r0;
    RegisterAction<bit<16>, bit<13>, bit<16>>(reg_cell_count_base_r0) ra_cell_count_base_set_r0 = {
        void apply(inout bit<16> stored, out bit<16> rv) {
            stored = meta.cell_count_old_r0;
            rv     = stored;
        }
    };

    Register<bit<8>, bit<13>>(NUM_BUCKETS, 0) reg_cell_priority_r1;
    RegisterAction<bit<8>, bit<13>, bit<8>>(reg_cell_priority_r1) ra_cell_priority_r1 = {
        void apply(inout bit<8> stored, out bit<8> rv) {
            if (stored < meta.priority_plus_one) {
                stored = meta.priority_plus_one;
                rv = OUTCOME_WRITE;
            } else if (stored == meta.priority_plus_one) {
                rv = OUTCOME_MAYBE_HIT;
            } else {
                rv = OUTCOME_MISS;
            }
        }
    };
    Register<bit<32>, bit<13>>(NUM_BUCKETS, 0) reg_cell_src_r1;
    RegisterAction<bit<32>, bit<13>, bit<8>>(reg_cell_src_r1) ra_cell_src_r1 = {
        void apply(inout bit<32> stored, out bit<8> rv) {
            if (meta.outcome_priority_r1 == OUTCOME_WRITE) {
                stored = hdr.ipv4.src_addr;
                rv = OUTCOME_WRITE;
            } else if (stored == hdr.ipv4.src_addr) {
                rv = OUTCOME_SRC_MATCH;
            } else {
                rv = OUTCOME_MISS;
            }
        }
    };
    Register<bit<32>, bit<13>>(NUM_BUCKETS, 0) reg_cell_dst_r1;
    RegisterAction<bit<32>, bit<13>, bit<8>>(reg_cell_dst_r1) ra_cell_dst_r1 = {
        void apply(inout bit<32> stored, out bit<8> rv) {
            if (meta.outcome_src_r1 == OUTCOME_WRITE) {
                stored = hdr.ipv4.dst_addr;
                rv = OUTCOME_WRITE;
            } else if (stored == hdr.ipv4.dst_addr) {
                rv = OUTCOME_HIT;
            } else {
                rv = OUTCOME_MISS;
            }
        }
    };
    Register<bit<16>, bit<13>>(NUM_BUCKETS, 0) reg_cell_count_r1;
    RegisterAction<bit<16>, bit<13>, bit<16>>(reg_cell_count_r1) ra_cell_count_r1 = {
        void apply(inout bit<16> stored, out bit<16> rv) {
            rv = stored;
            stored = stored |+| 16w1;
        }
    };
    Register<bit<16>, bit<13>>(NUM_BUCKETS, 0) reg_cell_count_base_r1;
    RegisterAction<bit<16>, bit<13>, bit<16>>(reg_cell_count_base_r1) ra_cell_count_base_set_r1 = {
        void apply(inout bit<16> stored, out bit<16> rv) {
            stored = meta.cell_count_old_r1;
            rv     = stored;
        }
    };

    Register<bit<8>, bit<13>>(NUM_BUCKETS, 0) reg_cell_priority_r2;
    RegisterAction<bit<8>, bit<13>, bit<8>>(reg_cell_priority_r2) ra_cell_priority_r2 = {
        void apply(inout bit<8> stored, out bit<8> rv) {
            if (stored < meta.priority_plus_one) {
                stored = meta.priority_plus_one;
                rv = OUTCOME_WRITE;
            } else if (stored == meta.priority_plus_one) {
                rv = OUTCOME_MAYBE_HIT;
            } else {
                rv = OUTCOME_MISS;
            }
        }
    };
    Register<bit<32>, bit<13>>(NUM_BUCKETS, 0) reg_cell_src_r2;
    RegisterAction<bit<32>, bit<13>, bit<8>>(reg_cell_src_r2) ra_cell_src_r2 = {
        void apply(inout bit<32> stored, out bit<8> rv) {
            if (meta.outcome_priority_r2 == OUTCOME_WRITE) {
                stored = hdr.ipv4.src_addr;
                rv = OUTCOME_WRITE;
            } else if (stored == hdr.ipv4.src_addr) {
                rv = OUTCOME_SRC_MATCH;
            } else {
                rv = OUTCOME_MISS;
            }
        }
    };
    Register<bit<32>, bit<13>>(NUM_BUCKETS, 0) reg_cell_dst_r2;
    RegisterAction<bit<32>, bit<13>, bit<8>>(reg_cell_dst_r2) ra_cell_dst_r2 = {
        void apply(inout bit<32> stored, out bit<8> rv) {
            if (meta.outcome_src_r2 == OUTCOME_WRITE) {
                stored = hdr.ipv4.dst_addr;
                rv = OUTCOME_WRITE;
            } else if (stored == hdr.ipv4.dst_addr) {
                rv = OUTCOME_HIT;
            } else {
                rv = OUTCOME_MISS;
            }
        }
    };
    Register<bit<16>, bit<13>>(NUM_BUCKETS, 0) reg_cell_count_r2;
    RegisterAction<bit<16>, bit<13>, bit<16>>(reg_cell_count_r2) ra_cell_count_r2 = {
        void apply(inout bit<16> stored, out bit<16> rv) {
            rv = stored;
            stored = stored |+| 16w1;
        }
    };
    Register<bit<16>, bit<13>>(NUM_BUCKETS, 0) reg_cell_count_base_r2;
    RegisterAction<bit<16>, bit<13>, bit<16>>(reg_cell_count_base_r2) ra_cell_count_base_set_r2 = {
        void apply(inout bit<16> stored, out bit<16> rv) {
            stored = meta.cell_count_old_r2;
            rv     = stored;
        }
    };

    action set_egress(PortId_t port) { ig_tm_md.ucast_egress_port = port; }
    action drop_action()             { ig_dprsr_md.drop_ctl = 1; }

    table tbl_forward {
        key     = { hdr.ethernet.dst_addr : exact; }
        actions = { set_egress; drop_action; }
        const default_action = drop_action();
        size    = 1024;
    }

    apply {
        if (hdr.ipv4.isValid()) {
            meta.priority          = (bit<8>)hdr.ipv4.diffserv[7:5];
            meta.priority_plus_one = meta.priority + 1;

            compute_bucket_r0();
            compute_bucket_r1();
            compute_bucket_r2();
            meta.p_max_local = ra_p_max_update.execute(0);

            get_rng();
            tbl_threshold.apply();
            if (meta.admit_sat != 0) { meta.admit = 8w1; } else { meta.admit = 8w0; }

            if (meta.admit == 1) {
                meta.outcome_priority_r0 = ra_cell_priority_r0.execute(meta.bucket_idx_r0);
                if (meta.outcome_priority_r0 != OUTCOME_MISS) {
                    meta.outcome_src_r0 = ra_cell_src_r0.execute(meta.bucket_idx_r0);
                } else {
                    meta.outcome_src_r0 = OUTCOME_MISS;
                }
                if (meta.outcome_src_r0 == OUTCOME_WRITE ||
                    meta.outcome_src_r0 == OUTCOME_SRC_MATCH) {
                    meta.outcome_dst_r0 = ra_cell_dst_r0.execute(meta.bucket_idx_r0);
                } else {
                    meta.outcome_dst_r0 = OUTCOME_MISS;
                }
                if (meta.outcome_dst_r0 == OUTCOME_WRITE ||
                    meta.outcome_dst_r0 == OUTCOME_HIT) {
                    meta.cell_count_old_r0 = ra_cell_count_r0.execute(meta.bucket_idx_r0);
                    if (meta.outcome_dst_r0 == OUTCOME_WRITE) {
                        ra_cell_count_base_set_r0.execute(meta.bucket_idx_r0);
                    }
                }

                meta.outcome_priority_r1 = ra_cell_priority_r1.execute(meta.bucket_idx_r1);
                if (meta.outcome_priority_r1 != OUTCOME_MISS) {
                    meta.outcome_src_r1 = ra_cell_src_r1.execute(meta.bucket_idx_r1);
                } else {
                    meta.outcome_src_r1 = OUTCOME_MISS;
                }
                if (meta.outcome_src_r1 == OUTCOME_WRITE ||
                    meta.outcome_src_r1 == OUTCOME_SRC_MATCH) {
                    meta.outcome_dst_r1 = ra_cell_dst_r1.execute(meta.bucket_idx_r1);
                } else {
                    meta.outcome_dst_r1 = OUTCOME_MISS;
                }
                if (meta.outcome_dst_r1 == OUTCOME_WRITE ||
                    meta.outcome_dst_r1 == OUTCOME_HIT) {
                    meta.cell_count_old_r1 = ra_cell_count_r1.execute(meta.bucket_idx_r1);
                    if (meta.outcome_dst_r1 == OUTCOME_WRITE) {
                        ra_cell_count_base_set_r1.execute(meta.bucket_idx_r1);
                    }
                }

                meta.outcome_priority_r2 = ra_cell_priority_r2.execute(meta.bucket_idx_r2);
                if (meta.outcome_priority_r2 != OUTCOME_MISS) {
                    meta.outcome_src_r2 = ra_cell_src_r2.execute(meta.bucket_idx_r2);
                } else {
                    meta.outcome_src_r2 = OUTCOME_MISS;
                }
                if (meta.outcome_src_r2 == OUTCOME_WRITE ||
                    meta.outcome_src_r2 == OUTCOME_SRC_MATCH) {
                    meta.outcome_dst_r2 = ra_cell_dst_r2.execute(meta.bucket_idx_r2);
                } else {
                    meta.outcome_dst_r2 = OUTCOME_MISS;
                }
                if (meta.outcome_dst_r2 == OUTCOME_WRITE ||
                    meta.outcome_dst_r2 == OUTCOME_HIT) {
                    meta.cell_count_old_r2 = ra_cell_count_r2.execute(meta.bucket_idx_r2);
                    if (meta.outcome_dst_r2 == OUTCOME_WRITE) {
                        ra_cell_count_base_set_r2.execute(meta.bucket_idx_r2);
                    }
                }
            }
        }

        if (ig_intr_md.ingress_port == 9w8) {
            ig_tm_md.ucast_egress_port = 9w16;
        } else if (ig_intr_md.ingress_port == 9w16) {
            ig_tm_md.ucast_egress_port = 9w8;
        } else {
            ig_dprsr_md.drop_ctl = 1;
        }
    }
}

parser SwitchEgressParser(packet_in pkt,
                          out headers_t hdr,
                          out eg_metadata_t meta,
                          out egress_intrinsic_metadata_t eg_intr_md) {
    state start {
        pkt.extract(eg_intr_md);
        transition accept;
    }
}

control SwitchEgress(inout headers_t hdr,
                     inout eg_metadata_t meta,
                     in    egress_intrinsic_metadata_t              eg_intr_md,
                     in    egress_intrinsic_metadata_from_parser_t  eg_prsr_md,
                     inout egress_intrinsic_metadata_for_deparser_t eg_dprsr_md,
                     inout egress_intrinsic_metadata_for_output_port_t eg_oport_md) {
    apply {}
}

control SwitchEgressDeparser(packet_out pkt,
                             inout headers_t hdr,
                             in eg_metadata_t meta,
                             in egress_intrinsic_metadata_for_deparser_t eg_dprsr_md) {
    apply { pkt.emit(hdr); }
}

Pipeline(SwitchIngressParser(),
         SwitchIngress(),
         SwitchIngressDeparser(),
         SwitchEgressParser(),
         SwitchEgress(),
         SwitchEgressDeparser()) pipe;

Switch(pipe) main;
