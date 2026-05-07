#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <iomanip>
#include <random>
#include <set>
#include <string>
#include <vector>

#ifdef _WIN32
typedef int socklen_t;
using sock_t = SOCKET;
const sock_t BAD_SOCKET = INVALID_SOCKET;
#else
using sock_t = int;
const sock_t BAD_SOCKET = -1;
#endif

using namespace std;

#define DNS_QUERY 0x0000
#define DNS_RESPONSE 0x8000
#define DNS_STDQUERY 0x0000
#define DNS_RD 0x0100
#define DNS_A 1
#define DNS_PTR 12
#define DNS_INET 1
#define MAX_DNS_SIZE 512
#define MAX_ATTEMPTS 3

#pragma pack(push, 1)
struct FixedDNSHeader {
    uint16_t id;
    uint16_t flags;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
};

struct QueryHeader {
    uint16_t qtype;
    uint16_t qclass;
};

struct DNSAnswerHdr {
    uint16_t type;
    uint16_t klass;
    uint32_t ttl;
    uint16_t len;
};
#pragma pack(pop)

static int last_err() {
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

static void closesock(sock_t sock) {
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
}

static bool is_ipv4(const string& s) {
    in_addr addr{};
    return inet_pton(AF_INET, s.c_str(), &addr) == 1;
}

static string ptr_from_ip(const string& ip) {
    vector<string> parts;
    string cur;
    for (char c : ip) {
        if (c == '.') {
            parts.push_back(cur);
            cur.clear();
        }
        else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) parts.push_back(cur);
    if (parts.size() != 4) return "";
    string out;
    for (int i = 3; i >= 0; --i) {
        out += parts[i];
        out.push_back('.');
    }
    out += "in-addr.arpa";
    return out;
}

static size_t write_dns_name(uint8_t* buf, const string& name) {
    size_t off = 0;
    size_t i = 0;
    while (i < name.size()) {
        size_t dot = name.find('.', i);
        if (dot == string::npos) dot = name.size();
        size_t len = dot - i;
        buf[off++] = static_cast<uint8_t>(len);
        memcpy(buf + off, name.data() + i, len);
        off += len;
        i = dot + 1;
    }
    buf[off++] = 0;
    return off;
}

static size_t build_query(uint8_t* buf, const string& name, uint16_t qtype, uint16_t txid) {
    // pack header and the single question by hand
    FixedDNSHeader* hdr = reinterpret_cast<FixedDNSHeader*>(buf);
    hdr->id = htons(txid);
    hdr->flags = htons(DNS_QUERY | DNS_RD | DNS_STDQUERY);
    hdr->qdcount = htons(1);
    hdr->ancount = 0;
    hdr->nscount = 0;
    hdr->arcount = 0;
    size_t off = sizeof(FixedDNSHeader);
    off += write_dns_name(buf + off, name);
    QueryHeader* qh = reinterpret_cast<QueryHeader*>(buf + off);
    qh->qtype = htons(qtype);
    qh->qclass = htons(DNS_INET);
    off += sizeof(QueryHeader);
    return off;
}

struct NameParseResult {
    bool ok;
    size_t consumed;
    string value;
    string err;
};

static NameParseResult parse_name(const uint8_t* pkt, size_t size, size_t start) {
    NameParseResult res{ true, 0, "", "" };
    set<size_t> visited;
    size_t pos = start;
    bool jumped = false;
    size_t safety = 0;
    while (true) {
        if (pos >= size) {
            res.ok = false;
            res.err = "++ invalid record: truncated name";
            return res;
        }
        uint8_t len = pkt[pos];
        if ((len & 0xC0) == 0xC0) {
            // compressed pointer jumps
            if (pos + 1 >= size) {
                res.ok = false;
                res.err = "++ invalid record: truncated jump offset";
                return res;
            }
            uint16_t ptr = static_cast<uint16_t>((len & 0x3F) << 8 | pkt[pos + 1]);
            if (ptr >= size) {
                res.ok = false;
                res.err = "++ invalid record: jump beyond packet boundary";
                return res;
            }
            if (ptr < sizeof(FixedDNSHeader)) {
                res.ok = false;
                res.err = "++ invalid record: jump into fixed DNS header";
                return res;
            }
            if (!visited.insert(ptr).second) {
                res.ok = false;
                res.err = "++ invalid record: jump loop";
                return res;
            }
            if (!jumped) res.consumed += 2;
            pos = ptr;
            jumped = true;
            if (++safety > 40) {
                res.ok = false;
                res.err = "++ invalid record: jump loop";
                return res;
            }
            continue;
        }
        if (len == 0) {
            if (!jumped) res.consumed += 1;
            return res;
        }
        if (pos + 1 + len > size) {
            res.ok = false;
            res.err = "++ invalid record: truncated name";
            return res;
        }
        if (!jumped) res.consumed += 1 + len;
        if (!res.value.empty()) res.value.push_back('.');
        res.value.append(reinterpret_cast<const char*>(pkt + pos + 1), len);
        pos += 1 + len;
    }
}

static bool print_error(const string& msg) {
    cout << "  " << msg << "\n";
    return false;
}

static bool parse_questions(const uint8_t* pkt, size_t size, size_t count, size_t& off) {
    cout << "  ------------ [questions] ----------\n";
    for (size_t i = 0; i < count; ++i) {
        if (off >= size) return print_error("++ invalid section: not enough records");
        auto name = parse_name(pkt, size, off);
        if (!name.ok) return print_error(name.err);
        if (off + name.consumed + sizeof(QueryHeader) > size) return print_error("++ invalid section: not enough records");
        off += name.consumed;
        QueryHeader qh{};
        memcpy(&qh, pkt + off, sizeof(QueryHeader));
        off += sizeof(QueryHeader);
        cout << "        " << (name.value.empty() ? "." : name.value) << " type " << ntohs(qh.qtype) << " class " << ntohs(qh.qclass) << "\n";
    }
    return true;
}

struct RRPrint {
    string name;
    uint16_t type;
    uint16_t klass;
    uint32_t ttl;
    uint16_t len;
    size_t data_off;
};

static bool parse_rr(const uint8_t* pkt, size_t size, size_t& off, RRPrint& out) {
    if (off >= size) return print_error("++ invalid section: not enough records");
    auto name = parse_name(pkt, size, off);
    if (!name.ok) return print_error(name.err);
    out.name = name.value.empty() ? "." : name.value;
    if (off + name.consumed + sizeof(DNSAnswerHdr) > size) return print_error("++ invalid record: truncated RR answer header");
    off += name.consumed;
    DNSAnswerHdr hdr{};
    memcpy(&hdr, pkt + off, sizeof(DNSAnswerHdr));
    out.type = ntohs(hdr.type);
    out.klass = ntohs(hdr.klass);
    out.ttl = ntohl(hdr.ttl);
    out.len = ntohs(hdr.len);
    off += sizeof(DNSAnswerHdr);
    out.data_off = off;
    if (off + out.len > size) return print_error("++ invalid record: RR value length stretches the answer beyond packet");
    off += out.len;
    return true;
}

static bool print_rr_value(const uint8_t* pkt, size_t size, const RRPrint& rr) {
    if (rr.type == DNS_A && rr.len == 4) {
        char ipbuf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, pkt + rr.data_off, ipbuf, sizeof(ipbuf));
        cout << "        " << rr.name << " A " << ipbuf << " TTL = " << rr.ttl << "\n";
        return true;
    }
    if (rr.type == 2 || rr.type == 5 || rr.type == DNS_PTR) {
        auto name = parse_name(pkt, size, rr.data_off);
        if (!name.ok) return print_error(name.err);
        string type_str = rr.type == 2 ? "NS" : (rr.type == 5 ? "CNAME" : "PTR");
        cout << "        " << rr.name << " " << type_str << " " << (name.value.empty() ? "." : name.value) << " TTL = " << rr.ttl << "\n";
        return true;
    }
    return true;
}

static bool parse_section(const uint8_t* pkt, size_t size, size_t count, size_t& off, const string& label) {
    if (count == 0) return true;
    cout << "  ------------ [" << label << "] ----------" << (label.size() < 8 ? "-" : "") << "\n";
    for (size_t i = 0; i < count; ++i) {
        RRPrint rr{};
        if (!parse_rr(pkt, size, off, rr)) return false;
        if (!print_rr_value(pkt, size, rr)) return false;
    }
    return true;
}

static string hex4(uint16_t v) {
    char buf[5];
    snprintf(buf, sizeof(buf), "%04X", v);
    return string(buf);
}

static bool parse_packet(const vector<uint8_t>& pkt, uint16_t expected_txid) {
    if (pkt.size() < sizeof(FixedDNSHeader)) return print_error("++ invalid reply: packet smaller than fixed DNS header");
    const uint8_t* data = pkt.data();
    FixedDNSHeader hdr{};
    memcpy(&hdr, data, sizeof(FixedDNSHeader));
    uint16_t txid = ntohs(hdr.id);
    uint16_t flags = ntohs(hdr.flags);
    uint16_t qd = ntohs(hdr.qdcount);
    uint16_t an = ntohs(hdr.ancount);
    uint16_t ns = ntohs(hdr.nscount);
    uint16_t ar = ntohs(hdr.arcount);
    if (txid != expected_txid) return print_error("++ invalid reply: TXID mismatch, sent 0x" + hex4(expected_txid) + ", received 0x" + hex4(txid));
    size_t off = sizeof(FixedDNSHeader);
    cout << "  TXID 0x" << uppercase << hex << setw(4) << setfill('0') << txid << nouppercase << dec << ", flags 0x" << hex << setw(4) << setfill('0') << flags << nouppercase << dec
        << ", questions " << qd << ", answers " << an << ", authority " << ns << ", additional " << ar << "\n";
    cout << setfill(' ');
    int rcode = flags & 0x000F;
    if (rcode == 0) {
        cout << "  succeeded with Rcode = 0\n";
    }
    else {
        cout << "  failed with Rcode = " << rcode << "\n";
        return true;
    }
    if (!parse_questions(data, pkt.size(), qd, off)) return false;
    if (!parse_section(data, pkt.size(), an, off, "answers")) return false;
    if (!parse_section(data, pkt.size(), ns, off, "authority")) return false;
    if (!parse_section(data, pkt.size(), ar, off, "additional")) return false;
    return true;
}

static string usage_msg(const string& prog) {
    return "Usage: " + prog + " <lookup> <dns_server_ip>";
}

int main(int argc, char** argv) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        cerr << "WSAStartup failed\n";
        return 1;
    }
#endif

    if (argc != 3) {
        cout << usage_msg(argv[0]) << "\n";
#ifdef _WIN32
        WSACleanup();
#endif
        return 0;
    }

    string lookup = argv[1];
    string server_ip = argv[2];
    bool ptr = is_ipv4(lookup);
    string query_name = ptr ? ptr_from_ip(lookup) : lookup;
    if (ptr && query_name.empty()) {
        cerr << "Bad IP address\n";
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    random_device rd;
    uint16_t txid = static_cast<uint16_t>(rd());
    uint16_t qtype = ptr ? DNS_PTR : DNS_A;

    cout << "Lookup : " << lookup << "\n";
    printf("Query   : %s, type %d, TXID 0x%.4X\n", query_name.c_str(), qtype, txid);
    cout << "Server : " << server_ip << "\n";
    cout << "********************************\n";

    sock_t sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock == BAD_SOCKET) {
        cerr << "socket error " << last_err() << "\n";
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    local.sin_port = htons(0);
    if (bind(sock, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0) {
        cerr << "bind error " << last_err() << "\n";
        closesock(sock);
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    sockaddr_in remote{};
    remote.sin_family = AF_INET;
    remote.sin_port = htons(53);
    if (inet_pton(AF_INET, server_ip.c_str(), &remote.sin_addr) != 1) {
        cerr << "Bad server IP\n";
        closesock(sock);
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

    uint8_t packet[MAX_DNS_SIZE];
    size_t pkt_size = build_query(packet, query_name, qtype, txid);

    bool got = false;
    for (int attempt = 0; attempt < MAX_ATTEMPTS; ++attempt) {
        auto start = chrono::steady_clock::now();
        int sent = sendto(sock, reinterpret_cast<const char*>(packet), pkt_size, 0, reinterpret_cast<sockaddr*>(&remote), sizeof(remote));
        if (sent < 0) {
            cout << "Attempt " << attempt << " with " << pkt_size << " bytes... socket error " << last_err() << "\n";
            closesock(sock);
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }

        fd_set fd;
        FD_ZERO(&fd);
        FD_SET(sock, &fd);
        timeval tv{};
        tv.tv_sec = 10;
        tv.tv_usec = 0;
        // waiting up to 10s for a reply
        int ready = select(sock + 1, &fd, nullptr, nullptr, &tv);
        if (ready == 0) {
            cout << "Attempt " << attempt << " with " << pkt_size << " bytes... timeout in 10000 ms\n";
            continue;
        }
        if (ready < 0) {
            cout << "Attempt " << attempt << " with " << pkt_size << " bytes... socket error " << last_err() << "\n";
            closesock(sock);
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }

        sockaddr_in sender{};
        socklen_t slen = sizeof(sender);
        vector<uint8_t> buf(MAX_DNS_SIZE);
        int recvd = recvfrom(sock, reinterpret_cast<char*>(buf.data()), buf.size(), 0, reinterpret_cast<sockaddr*>(&sender), &slen);
        auto end = chrono::steady_clock::now();
        long long ms = chrono::duration_cast<chrono::milliseconds>(end - start).count();
        if (recvd < 0) {
            cout << "Attempt " << attempt << " with " << pkt_size << " bytes... socket error " << last_err() << "\n";
            closesock(sock);
#ifdef _WIN32
            WSACleanup();
#endif
            return 1;
        }
        buf.resize(static_cast<size_t>(recvd));
        cout << "Attempt " << attempt << " with " << pkt_size << " bytes... response in " << ms << " ms with " << recvd << " bytes\n";
        if (sender.sin_addr.s_addr != remote.sin_addr.s_addr || sender.sin_port != remote.sin_port) {
            print_error("++ invalid reply: unexpected source");
            break;
        }
        got = parse_packet(buf, txid);
        break;
    }

    closesock(sock);
#ifdef _WIN32
    WSACleanup();
#endif
    if (!got) {
        return 1;
    }
    return 0;
}
