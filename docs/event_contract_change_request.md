# TraceTree Event Contract Change Request (RFC-001)

**Status:** Proposed  
**Target Contract Version:** `TRACETREE_EVENT_VERSION = 2`  
**Current ABI Version:** 1 (Frozen in `ebpf/events.h`)  
**Proposed Addition:** `TRACETREE_ADDR_METADATA 6`

---

## 1. Problem Statement
Cloud instances in AWS, GCP, Azure, and OpenStack expose instance metadata APIs at the Link-Local address `169.254.169.254` (e.g. AWS IMDSv1/v2). In modern software supply chain attacks and agent compromises, querying `169.254.169.254` is a premier technique for stealing cloud IAM role credentials and security tokens.

In Contract Version 1:
- `169.254.0.0/16` is classified in kernel space under `TRACETREE_ADDR_PRIVATE` (value `2`), which groups Link-Local together with RFC 1918 private subnets.
- Userspace must perform secondary inspection of the 16-byte address buffer to distinguish routine private traffic from dangerous cloud metadata exfiltration.

## 2. Proposed Contract Modification
Define a new first-class address class in `ebpf/events.h`:

```c
/* Proposed for Contract Version 2 in ebpf/events.h */
#define TRACETREE_ADDR_LOOPBACK 1
#define TRACETREE_ADDR_PRIVATE  2
#define TRACETREE_ADDR_PUBLIC   3
#define TRACETREE_ADDR_UNIX     4
#define TRACETREE_ADDR_OTHER    5
#define TRACETREE_ADDR_METADATA 6 /* Cloud metadata (169.254.169.254, ::ffff:169.254.169.254) */
```

## 3. Kernel Classification Logic
In the eBPF socket connect probe:
1. Check for IPv4 `169.254.169.254` (`0xa9fea9fe` in host byte order / big endian match).
2. Check for IPv4-mapped IPv6 `::ffff:169.254.169.254`.
3. If matched, immediately set `addr_class = TRACETREE_ADDR_METADATA` (6) before ring buffer submission.

## 4. Current Workaround in Contract Version 1
While `ebpf/events.h` remains frozen under Version 1 ABI stability rules:
- Userspace mapper `monitor.ebpf_schema.map_ebpf_to_parsed_data()` inspects `addr_bytes` for `b"\xa9\xfe\xa9\xfe"` or mapped `b"\x00"*10 + b"\xff\xff\xa9\xfe\xa9\xfe"`.
- It sets `is_cloud_metadata = True`, `category = "cloud_metadata"`, `risk_score = 10.0`, and flags the event in `parsed_data["flags"]`.
