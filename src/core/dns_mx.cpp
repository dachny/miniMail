#include "core/dns_mx.hpp"

#include <algorithm>

#ifdef _WIN32
#include <windows.h>
#include <windns.h>
#else
#include <arpa/nameser.h>
#include <netinet/in.h>
#include <resolv.h>
#endif

namespace minimail::dns {

std::vector<MxRecord> resolve_mx(const std::string& domain) {
    std::vector<MxRecord> result;
    if (domain.empty()) return result;

#ifdef _WIN32
    PDNS_RECORDA records = nullptr;
    DNS_STATUS status = DnsQuery_A(
        domain.c_str(),
        DNS_TYPE_MX,
        DNS_QUERY_STANDARD,
        nullptr,
        reinterpret_cast<PDNS_RECORD*>(&records),
        nullptr);

    if (status == 0 && records) {
        for (PDNS_RECORDA rec = records; rec != nullptr; rec = rec->pNext) {
            if (rec->wType == DNS_TYPE_MX && rec->Data.MX.pNameExchange) {
                std::string host = rec->Data.MX.pNameExchange;
                while (!host.empty() && host.back() == '.') host.pop_back();
                if (!host.empty()) {
                    result.push_back({rec->Data.MX.wPreference, std::move(host)});
                }
            }
        }
        DnsRecordListFree(reinterpret_cast<PDNS_RECORD>(records), DnsFreeRecordList);
    }
#else
    unsigned char answer[4096];
    int len = res_query(domain.c_str(), C_IN, T_MX, answer, sizeof(answer));
    if (len > 0) {
        ns_msg handle;
        if (ns_initparse(answer, len, &handle) == 0) {
            int count = ns_msg_count(handle, ns_s_an);
            for (int i = 0; i < count; ++i) {
                ns_rr rr;
                if (ns_parserr(&handle, ns_s_an, i, &rr) == 0 && ns_rr_type(rr) == ns_t_mx) {
                    const unsigned char* rdata = ns_rr_rdata(rr);
                    if (ns_rr_rdlen(rr) > 2) {
                        uint16_t pref = ns_get16(rdata);
                        char host_buf[NS_MAXDNAME]{};
                        if (dn_expand(ns_msg_base(handle), ns_msg_end(handle),
                                      rdata + 2, host_buf, sizeof(host_buf)) > 0) {
                            std::string host(host_buf);
                            while (!host.empty() && host.back() == '.') host.pop_back();
                            if (!host.empty()) {
                                result.push_back({pref, std::move(host)});
                            }
                        }
                    }
                }
            }
        }
    }
#endif

    std::sort(result.begin(), result.end(), [](const MxRecord& a, const MxRecord& b) {
        return a.priority < b.priority;
    });

    // RFC 5321: если MX-записи отсутствуют, пробуем доставить на A/AAAA самого домена
    if (result.empty()) {
        result.push_back({0, domain});
    }
    return result;
}

} // namespace minimail::dns