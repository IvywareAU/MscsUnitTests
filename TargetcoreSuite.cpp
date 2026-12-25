// Copyright © 2026 Khrustal & Mann
//              MELBOURNE, VICTORIA, AUSTRALIA, 3000
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied. See the License for the specific language governing
// permissions and limitations under the License.
//
// TargetcoreSuite.cpp
//
// Unit tests for the Targetcore networking kernel.
//
// Two layers are covered:
//   1. P2PeerMsg32 value plumbing -- source/destin addressing, priority and
//      payload round-trip -- which needs only the message object, no wire.
//   2. End-to-end dispatch -- two P2PeerHubs in one process exchanging a
//      broadcast purely in memory via PostP2Pmsg(msg, targetHub.GetHubID()),
//      the lightest path that still drives a hub pump and On_P2PeerBCast.
//      (This mirrors _Targetcore_UseExamples\LocalInMemoryTest.)

#include "stdafx.h"

#include "P2Pwin32.h"
#include "P2PeerHub.h"
#include "P2PeerMsg.h"
#include "P2PeerAppFields.hpp"  // app fields: MsgFieldAccessPlan.md F3
#include "Msgexception.h"
#include "Targetcore_c.h"      // the flat C surface (sink + handle-guard cases below)
#include "Msgcore_c.h"         // the body of a message, through the C API (Test_CApiMsgBody)
#include "MsgCurs.h"
#include "P2PCngCrypto.h"      // p2pcng::SelfTest — crypto KATs
#include "P2PIdentityStore.h"  // p2pcng identity storage — DPAPI / allow-list
#include "P2PAuthLogin.h"      // p2pauth login proof — signature over the login
#include "P2Peerio.h"          // the crypto seam — Encrypt/DecryptP2PiomageSwap
#include "P2PeerioGcm.h"       // AES-256-GCM implementation of P2PeerioCrypto
#include "P2PeerSeal.h"        // p2pseal end-to-end payload confidentiality

#ifdef _MSC_VER
#include <crtdbg.h>            // the dead-window swap case checks the debug heap
#endif
#ifndef _WIN32
#include <sys/stat.h>          // stat/chmod - off Windows the file MODE is the key protection
#endif

#include "TestFramework.h"

#include <string>
#include <vector>
#include <memory>
#include <thread>              // the c_name() race case drives it from two threads
#include <atomic>
#include <functional>

using namespace std;

// ---------------------------------------------------------------------------
// P2PeerMsg32 : addressing + payload round-trip (no hub, no transport)
// ---------------------------------------------------------------------------
static void Test_MessageValuePlumbing()
{
    TF_CASE("P2PeerMsg32 round-trips source and destination addresses")
    {
        P2PaddrSTR strSrc = L"Mesh.NodeA";
        P2PaddrSTR strDst = L"Mesh.NodeB";
        const wchar_t szPayload[] = L"payload";
        P2Psize_t    nBytes = (P2Psize_t)sizeof(szPayload);

        P2PeerMsg32 oMsg(strSrc, strDst, P2Pmsg_BCast, szPayload, nBytes);

        TF_CHECK(oMsg.GetSource() != nullptr);
        TF_CHECK(oMsg.GetDestin() != nullptr);
        TF_CHECK(wcscmp(oMsg.GetSource(), strSrc) == 0);
        TF_CHECK(wcscmp(oMsg.GetDestin(), strDst) == 0);
    }

    TF_CASE("P2PeerMsg32 preserves its payload bytes and size")
    {
        P2PaddrSTR strSrc = L"Mesh.NodeA";
        P2PaddrSTR strDst = L"Mesh.NodeB";
        const wchar_t szPayload[] = L"hello-in-memory";
        P2Psize_t    nBytes = (P2Psize_t)sizeof(szPayload);

        P2PeerMsg32 oMsg(strSrc, strDst, P2Pmsg_BCast, szPayload, nBytes);

        TF_CHECK_EQ((int)oMsg.DataSize(), (int)nBytes);
        const char* pData = oMsg.Data();
        TF_CHECK(pData != nullptr);
        if (pData)
            TF_CHECK(memcmp(pData, szPayload, nBytes) == 0);
    }

    TF_CASE("SetSource / SetDestin overwrite the addresses")
    {
        P2PeerMsg32 oMsg(L"old.src", L"old.dst", P2Pmsg_BCast, L"x", (P2Psize_t)sizeof(wchar_t) * 2);
        oMsg.SetSource(L"new.src");
        oMsg.SetDestin(L"new.dst");
        TF_CHECK(wcscmp(oMsg.GetSource(), L"new.src") == 0);
        TF_CHECK(wcscmp(oMsg.GetDestin(), L"new.dst") == 0);
    }

    TF_CASE("priority is stored and read back")
    {
        P2PeerMsg32 oMsg(L"s", L"d", P2Pmsg_BCast, L"x", (P2Psize_t)sizeof(wchar_t) * 2);
        oMsg.SetPriority(42);
        TF_CHECK_EQ((int)oMsg.Priority(), 42);
    }
}

// ---------------------------------------------------------------------------
// Application fields -- P2PeerAppFields.hpp (MsgFieldAccessPlan.md, F3)
//
// The facade side of the interop cases is reproduced from TargetFacade's own
// source rather than linked: this runner links msgcore + targetcore and
// nothing else, by design. Each reproduction names the function it copies, so
// a change there is a change to make here. The real facade round trip, over a
// link, is FacadeExamples/FieldViewTest.
// ---------------------------------------------------------------------------
namespace {

struct AppTelemetry : MsgView
{
    MSG_FIELD ( device, std::wstring );
    MSG_FIELD ( uptime, int );
    MSG_FIELD ( Dst,    std::wstring );    // the envelope's name, on purpose
};

bool AppThrows ( const std::function<void()>& fn )
{
    try { fn(); return false; }
    catch ( P2Pevent* pEVT ) { if ( pEVT ) pEVT->Cancel(false); return true; }
}

// FacadeHub::GetField: the field's c_vBlob() and r_data().c_size(), or "no
// such field" when either throws -- which is what a facade receiver sees.
bool FacadeGetField ( P2PeerMsg& msg, LPCWSTR name, std::vector<unsigned char>& out )
{
    out.clear();
    try
    {
        P3PmsgItem& root = msg.r_item(VBLockBSTR_ROOT);
        if ( !root.Exists(L"P2PF$Fields") ) return false;
        P3PmsgItem& fields = root.SelectItem(L"P2PF$Fields");
        if ( !fields.Exists(name) ) return false;
        P3PmsgItem& f = fields.SelectItem(name);
        const void* pv = f.c_vBlob();
        size_t      cb = f.r_data().c_size();
        if ( cb ) out.assign((const unsigned char*)pv, (const unsigned char*)pv + cb);
        return true;
    }
    catch ( P2Pevent* pEVT ) { if ( pEVT ) pEVT->Cancel(false); return false; }
}

// The facade is Windows-only, so its "wchar_t" bytes ARE UTF-16 units. Written
// with char16_t here so the reproduction means the same bytes on Linux, where
// wchar_t is 4 bytes. The test strings are ASCII, so one unit is one character.
std::vector<unsigned char> Utf16Bytes ( const std::wstring& s )   // with the NUL
{
    std::vector<unsigned char> out ( ( s.size() + 1 ) * sizeof(char16_t), 0 );
    for ( size_t i = 0; i < s.size(); ++i )
    {
        char16_t u = (char16_t)s[i];
        std::memcpy ( &out[i * sizeof u], &u, sizeof u );
    }
    return out;
}
std::wstring FromUtf16 ( const unsigned char* pb, size_t nUnits )
{
    std::wstring out;
    for ( size_t i = 0; i < nUnits; ++i )
    {
        char16_t u; std::memcpy ( &u, pb + i * sizeof u, sizeof u );
        out += (wchar_t)u;
    }
    return out;
}

// p2pf::Message::fieldText: the bytes as UTF-16, minus ONE terminator.
std::wstring FacadeFieldText ( const std::vector<unsigned char>& v )
{
    if ( v.size() < sizeof(char16_t) ) return std::wstring();
    return FromUtf16 ( &v[0], v.size() / sizeof(char16_t) - 1 );
}

// FacadeHub::FieldNames: P2PF$Names to its terminator, split on tabs.
std::vector<std::wstring> FacadeFieldNames ( P2PeerMsg& msg )
{
    std::vector<std::wstring> out;
    P3PmsgItem& root = msg.r_item(VBLockBSTR_ROOT);
    if ( !root.Exists(L"P2PF$Names") ) return out;
    P3PmsgItem& n = root.SelectItem(L"P2PF$Names");
    const unsigned char* pb = (const unsigned char*)n.c_vBlob();
    size_t uMax = n.r_data().c_size() / sizeof(char16_t), uLen = 0;
    for ( ; uLen < uMax; ++uLen )
    {
        char16_t u; std::memcpy ( &u, pb + uLen * sizeof u, sizeof u );
        if ( !u ) break;
    }
    std::wstring all = FromUtf16 ( pb, uLen ), one;
    for ( wchar_t c : all )
        if ( c == L'\t' ) { if ( !one.empty() ) out.push_back(one); one.clear(); }
        else one += c;
    if ( !one.empty() ) out.push_back(one);
    return out;
}

// FacadeHub::PostMsg: each field a BLOB16 through (const void*), then the index.
void FacadePostFields ( P2PeerMsg& msg
                      , const std::vector<std::pair<std::wstring, std::vector<unsigned char>>>& f )
{
    static const unsigned char kEmpty = 0;
    P3PmsgItem& root = msg.r_item(VBLockBSTR_ROOT);
    if ( !root.Exists(L"P2PF$Fields") ) root.DeclareItem(L"P2PF$Fields", P3PmsgData());
    std::wstring names;
    for ( size_t i = 0; i < f.size(); ++i )
    {
        P3PmsgItem& item = root.SelectItem(L"P2PF$Fields");
        item.DeclareItem(f[i].first.c_str()
                        , P3PmsgData(f[i].second.empty() ? (const void*)&kEmpty
                                                         : (const void*)&f[i].second[0]
                                    , (VBLsize)f[i].second.size(), VBLockData_BLOB16)
                        , TRUE);
        if ( i ) names += L"\t";
        names += f[i].first;
    }
    std::vector<unsigned char> units = Utf16Bytes ( names );
    root.DeclareItem(L"P2PF$Names"
                    , P3PmsgData((const void*)&units[0], (VBLsize)units.size()
                                , VBLockData_BLOB16)
                    , TRUE);
}

template <class T> std::vector<unsigned char> BytesOf ( const T& v )
{
    return std::vector<unsigned char>((const unsigned char*)&v, (const unsigned char*)&v + sizeof v);
}
std::vector<unsigned char> TextBytes ( const wchar_t* s )   // SetFieldText's shape
{
    return Utf16Bytes ( s );
}

} // namespace

static void Test_AppFields()
{
    TF_CASE("AppField: fields go under P2PF$Fields as blobs, indexed in insertion order")
    {
        P2PeerMsg32 oMsg(L"App.Src", L"App.Dst", P2Pmsg_BCast, L"x", (P2Psize_t)sizeof(wchar_t) * 2);
        TF_CHECK(!HasAppFields(oMsg));
        AppField(oMsg, L"device") = L"sensor-04";
        AppField(oMsg, L"uptime") = 86400;
        AppField(oMsg, L"ratio")  = 0.5;
        AppField(oMsg, L"device") = L"sensor-05";      // a rewrite keeps its place
        TF_CHECK(HasAppFields(oMsg));

        std::vector<std::wstring> names = AppFieldNames(oMsg);
        TF_CHECK_EQ((int)names.size(), 3);
        if ( names.size() == 3 )
            TF_CHECK(names[0] == L"device" && names[1] == L"uptime" && names[2] == L"ratio");

        P3PmsgItem& fields = oMsg.r_item(VBLockBSTR_ROOT).SelectItem(L"P2PF$Fields");
        TF_CHECK_EQ((int)fields.SelectItem(L"uptime").r_data().DataType(), VBLockData_BLOB16);
        TF_CHECK(AppField(oMsg, L"device").AsText() == L"sensor-05");
        TF_CHECK_EQ(AppField(oMsg, L"uptime").AsInt(), 86400);

        TF_CHECK(AppField(oMsg, L"uptime").Erase());
        names = AppFieldNames(oMsg);
        TF_CHECK_EQ((int)names.size(), 2);
        if ( names.size() == 2 )
            TF_CHECK(names[0] == L"device" && names[1] == L"ratio");
    }

    TF_CASE("AppFields: a view cannot reach the routing envelope")
    {
        // By construction, not by a deny-list: every name resolves under
        // P2PF$Fields, so a field called Dst is just a field called Dst.
        P2PeerMsg32 oMsg(L"App.Src", L"App.Dst", P2Pmsg_BCast, L"x", (P2Psize_t)sizeof(wchar_t) * 2);
        MsgViewOf<AppTelemetry> msg(AppFields(oMsg));
        msg->Dst    = L"Evil.Dst";
        msg->device = L"sensor-04";
        AppField(oMsg, L"Src") = L"Evil.Src";
        AppField(oMsg, L"Tag") = 99;
        TF_CHECK(wcscmp(oMsg.GetDestin(), L"App.Dst") == 0);
        TF_CHECK(wcscmp(oMsg.GetSource(), L"App.Src") == 0);
        TF_CHECK(msg->Dst.Get() == L"Evil.Dst");       // it IS stored -- as a field
        TF_CHECK(!oMsg.r_item(VBLockBSTR_ROOT).Exists(L"Dst"));
    }

    TF_CASE("AppFields: the facade's limits are enforced at the write")
    {
        P2PeerMsg32 oMsg(L"App.Src", L"App.Dst", P2Pmsg_BCast, L"x", (P2Psize_t)sizeof(wchar_t) * 2);
        TF_CHECK(AppThrows([&]{ AppField(oMsg, L"P2PF$Names") = 1; }));   // reserved prefix
        TF_CHECK(AppThrows([&]{ AppField(oMsg, L"P2PFanything") = 1; }));
        TF_CHECK(AppThrows([&]{ AppField(oMsg, L"") = 1; }));
        std::wstring n64(64, L'n');
        TF_CHECK(AppThrows([&]{ AppField(oMsg, n64.c_str()) = 1; }));
        std::vector<unsigned char> big(8193, 0x5A), atCap(8192, 0x5A);
        TF_CHECK(AppThrows([&]{ AppField(oMsg, L"big") = MsgBlob(&big[0], big.size()); }));
        AppField(oMsg, L"max") = MsgBlob(&atCap[0], atCap.size());
        TF_CHECK_EQ((int)AppField(oMsg, L"max").AsBlob().size(), 8192);

        for ( int i = 1; i < 64; ++i )                        // 63 more: 64 in all
            AppField(oMsg, (L"f" + std::to_wstring(i)).c_str()) = i;
        TF_CHECK_EQ((int)AppFieldNames(oMsg).size(), 64);
        TF_CHECK(AppThrows([&]{ AppField(oMsg, L"one-too-many") = 1; }));
        AppField(oMsg, L"f1") = 100;                           // a rewrite is not a new field
        TF_CHECK_EQ(AppField(oMsg, L"f1").AsInt(), 100);
        TF_CHECK(!AppField(oMsg, L"one-too-many").Exists());
    }

    TF_CASE("AppFields -> facade: a facade receiver reads and lists what a direct client wrote")
    {
        P2PeerMsg32 oMsg(L"App.Src", L"App.Dst", P2Pmsg_BCast, L"x", (P2Psize_t)sizeof(wchar_t) * 2);
        MsgViewOf<AppTelemetry> msg(AppFields(oMsg));
        msg->device = L"sensor-04";
        msg->uptime = 86400;
        AppField(oMsg, L"ratio") = 0.25;
        AppField(oMsg, L"empty") = L"";

        std::vector<unsigned char> v;
        TF_CHECK(FacadeGetField(oMsg, L"device", v) && FacadeFieldText(v) == L"sensor-04");
        TF_CHECK(FacadeGetField(oMsg, L"uptime", v) && v == BytesOf((INT32)86400));
        TF_CHECK(FacadeGetField(oMsg, L"ratio", v) && v == BytesOf(0.25));
        TF_CHECK(FacadeGetField(oMsg, L"empty", v) && FacadeFieldText(v).empty() && v.size() == 2);
        TF_CHECK(!FacadeGetField(oMsg, L"absent", v));

        std::vector<std::wstring> names = FacadeFieldNames(oMsg);
        TF_CHECK_EQ((int)names.size(), 4);
        if ( names.size() == 4 )
            TF_CHECK(names[0] == L"device" && names[1] == L"uptime" &&
                     names[2] == L"ratio"  && names[3] == L"empty");
    }

    TF_CASE("AppFields -> facade: why it is Bytes -- a TYPED field is absent to the facade")
    {
        // The negative that justifies the coding. The same value written with
        // the default (typed) coding into the same item is invisible.
        P2PeerMsg32 oMsg(L"App.Src", L"App.Dst", P2Pmsg_BCast, L"x", (P2Psize_t)sizeof(wchar_t) * 2);
        AppField(oMsg, L"probe") = 1;                           // creates P2PF$Fields
        P3PmsgItem& root = oMsg.r_item(VBLockBSTR_ROOT);
        Field(root.SelectItem(L"P2PF$Fields"), L"typed") = 86400;
        std::vector<unsigned char> v;
        TF_CHECK(!FacadeGetField(oMsg, L"typed", v));
        TF_CHECK(FacadeGetField(oMsg, L"probe", v));
    }

    TF_CASE("facade -> AppFields: a direct client reads what a facade sender wrote")
    {
        P2PeerMsg32 oMsg(L"App.Src", L"App.Dst", P2Pmsg_BCast, L"x", (P2Psize_t)sizeof(wchar_t) * 2);
        const unsigned char raw[] = { 1, 2, 3 };
        FacadePostFields(oMsg, {
            { L"device",  TextBytes(L"sensor-04") },
            { L"uptime",  BytesOf((INT32)86400) },
            { L"serial",  BytesOf((INT64)9000000000LL) },
            { L"online",  std::vector<unsigned char>(1, 1) },
            { L"samples", std::vector<unsigned char>(raw, raw + sizeof raw) },
        });

        MsgViewOf<AppTelemetry> msg(AppFields(oMsg));
        TF_CHECK(msg->device.Get() == L"sensor-04");
        TF_CHECK_EQ((int)msg->uptime, 86400);
        TF_CHECK(AppField(oMsg, L"serial").AsInt64() == 9000000000LL);
        TF_CHECK(AppField(oMsg, L"online").AsBool());
        MsgBlob b = AppField(oMsg, L"samples").AsBlob();
        TF_CHECK(b.size() == 3 && b.bytes[2] == 3);

        std::vector<std::wstring> names = AppFieldNames(oMsg);
        TF_CHECK_EQ((int)names.size(), 5);
        // And a direct client ADDING to a facade-made message extends its
        // index rather than replacing it.
        AppField(oMsg, L"note") = L"added";
        names = FacadeFieldNames(oMsg);
        TF_CHECK_EQ((int)names.size(), 6);
        if ( names.size() == 6 ) TF_CHECK(names[0] == L"device" && names[5] == L"note");
    }

    TF_CASE("AppFields <-> facade: a short is 2 bytes and a time 8, both ways")
    {
        // The Bytes table both headers carry, gained 2026-10-03: short = 2
        // native bytes, time = an int64 of seconds since 1970.
        P2PeerMsg32 oMsg(L"App.Src", L"App.Dst", P2Pmsg_BCast, L"x", (P2Psize_t)sizeof(wchar_t) * 2);
        AppField(oMsg, L"channel") = (short)-3;
        AppField(oMsg, L"stamp")   = MsgTime(1700000000LL);
        std::vector<unsigned char> v;
        TF_CHECK(FacadeGetField(oMsg, L"channel", v) && v == BytesOf((INT16)-3));
        TF_CHECK(FacadeGetField(oMsg, L"stamp", v) && v == BytesOf((INT64)1700000000LL));

        P2PeerMsg32 oIn(L"App.Src", L"App.Dst", P2Pmsg_BCast, L"x", (P2Psize_t)sizeof(wchar_t) * 2);
        FacadePostFields(oIn, {
            { L"channel", BytesOf((INT16)7) },
            { L"stamp",   BytesOf((INT64)42) },
        });
        TF_CHECK_EQ((int)AppField(oIn, L"channel").AsShort(), 7);
        TF_CHECK(AppField(oIn, L"stamp").AsTime() == MsgTime(42));
        TF_CHECK(AppThrows([&]{ (void)AppField(oIn, L"channel").AsInt(); }));   // 2 bytes is not an int
    }
}

// ---------------------------------------------------------------------------
// P2Paddr::c_name() / c_hopname() — where the built name lives
//
// Both are const accessors that hand back a POINTER, so the text has to outlive
// the call. They used to build it in the object's own m_strHubname through a
// const_cast, which has two consequences this case pins down:
//
//   1. Two results from ONE address alias. The second call overwrites the first,
//      so a caller holding both is reading the same buffer twice. Deterministic,
//      single-threaded, and the first case below fails without the fix.
//   2. Two THREADS reading one address race. The build clears the string and
//      appends a character at a time, so a concurrent reader sees a half-built
//      name — and CString reallocation can free the buffer under it. That is
//      live code: GetP2PmsgHubName() (P2Pwin32.cpp) returns c_name() taken from
//      the process-wide hub record and every pump thread calls it.
//
// The name now goes to a per-thread ring (P2Peer.cpp, P2PaddrNameSlot).
// ---------------------------------------------------------------------------
static void Test_AddrNameAccessors()
{
    TF_CASE("two names read from one P2Paddr do not overwrite each other")
    {
        const P2Paddr oAddr(L"Race.Root.Middle.Leaf");

        //  Held at the same time, exactly as a diagnostic holds them when it
        //  passes several accessors to one Message() call.
        P2PaddrSTR pszLast = oAddr.c_name();        // last hop  -> "Leaf"
        P2PaddrSTR pszHop0 = oAddr.c_hopname(0);    // first hop -> "Race"

        TF_CHECK(pszLast != nullptr && pszHop0 != nullptr);
        TF_CHECK(pszLast != pszHop0);               // one buffer per result
        if (pszLast && pszHop0)
        {
            TF_CHECK(wcscmp(pszLast, L"Leaf") == 0);
            TF_CHECK(wcscmp(pszHop0, L"Race") == 0);
        }
    }

    TF_CASE("c_name() on one shared P2Paddr is correct from several threads")
    {
        //  const, and shared by reference: the const_cast in the old accessor is
        //  what made this a write.
        const P2Paddr    oAddr(L"Race.Root.Middle.Leaf");
        std::atomic<int> nWrong(0);
        std::atomic<int> nNull (0);

        //  4 x 20000 is ~80k reads of one buffer. The old build was
        //  clear-then-append-per-character, so the window is wide and a wrong
        //  read is not a rare interleaving - reverting the fix fails this in
        //  the first few hundred iterations.
        const int kThreads = 4;
        const int kReads   = 20000;

        std::vector<std::thread> vThreads;
        for (int t = 0; t < kThreads; ++t)
            vThreads.push_back(std::thread([&]()
            {
                for (int i = 0; i < kReads; ++i)
                {
                    P2PaddrSTR psz = oAddr.c_name();
                    if (!psz)                          { ++nNull;  continue; }
                    if (wcscmp(psz, L"Leaf") != 0)     { ++nWrong; }
                }
            }));

        for (size_t i = 0; i < vThreads.size(); ++i)
            vThreads[i].join();

        TF_CHECK_EQ(nNull.load(),  0);
        TF_CHECK_EQ(nWrong.load(), 0);
    }
}

// ---------------------------------------------------------------------------
// P2Paddr — the VNet qualifier (p2p_PeerLan_L7b.md §7, rules R1 and R2)
//
// [VNet:]addr. V:x is x inside the network mounted at the hub V, so ':' is a hop
// boundary exactly as '.' is: V:x is below V. Until 2026-10-14 the grammar was
// documented and nothing implemented it - a colon was an ordinary character,
// V:x matched nothing above it, GetVNet() had no body, and the two fields meant
// to hold the parse were never set and were dropped by every copy.
// ---------------------------------------------------------------------------
static void Test_AddrVNet()
{
    TF_CASE("':' is a hop boundary: V:x is routable through V and a child of it")
    {
        const P2Paddr oV(L"Lan.A.Plant");
        TF_CHECK(oV.IsRable(L"Lan.A.Plant:Root.Svc"));
        TF_CHECK(oV.IsChild(L"Lan.A.Plant:Root"));
        TF_CHECK(P2Paddr(L"Lan.A").IsRable(L"Lan.A.Plant:Root.Svc"));
        TF_CHECK(P2Paddr(L"Lan").IsChild(L"Lan.A.Plant:Root.Svc"));
        TF_CHECK(P2Paddr(L"Lan.A.Plant:Root").IsRable(L"Lan.A.Plant:Root.Svc"));
        TF_CHECK(P2Paddr(L"Lan.A.Plant:Root").IsChild(L"Lan.A.Plant:Root.Svc"));
        TF_CHECK(P2Paddr(L"Root").IsRable(L"Root:Lan.B.Talk"));
    }

    TF_CASE("the boundary still has to fall on a hop: V:x is not below VX or V.Y")
    {
        TF_CHECK(!P2Paddr(L"Lan.A.Pla").IsRable(L"Lan.A.Plant:Root"));
        TF_CHECK(!P2Paddr(L"Lan.A.Plant.Other").IsRable(L"Lan.A.Plant:Root"));
        TF_CHECK(!P2Paddr(L"Lan.A.Plant:Root.Svc").IsRable(L"Lan.A.Plant:Root"));
        TF_CHECK(!P2Paddr(L"Lan.A.Plant:Root").IsChild(L"Lan.A.Plant:Root"));
        // The mounted network is not the same place as a hub of the same name
        TF_CHECK(!P2Paddr(L"Lan.A.Plant:Root").IsRable(L"Lan.A.Plant.Root"));
        TF_CHECK(!P2Paddr(L"Lan.A.Plant.Root").IsRable(L"Lan.A.Plant:Root"));
    }

    TF_CASE("an address without a colon routes exactly as before")
    {
        TF_CHECK(P2Paddr(L"CEX.SDrvs").IsRable(L"CEX.SDrvs.AAD"));
        TF_CHECK(P2Paddr(L"CEX").IsRable(L"CEX.XDrvs"));
        TF_CHECK(!P2Paddr(L"CEX.SDrvs").IsRable(L"CEX.XDrvs"));
        TF_CHECK(P2Paddr(L"CEX").IsRable(L"CEX"));
        TF_CHECK(!P2Paddr(L"CEX.SDrvs").IsRable(L"CEX"));
        TF_CHECK(!P2Paddr(L"CEX.SDrvs").IsRable(L"CEX.SDrvsX"));
        TF_CHECK(!P2Paddr(L"CEX").IsChild(L"CEX"));
        TF_CHECK(!P2Paddr(L"CEX").IsChild(L"CEXTRA"));
    }

    TF_CASE("GetVNet / GetVNetAddr split on the FIRST colon, as the Java wire does")
    {
        const P2Paddr oQ(L"Lan.A.Plant:Root.Svc");
        TF_CHECK(oQ.HasVNet());
        TF_CHECK(wcscmp(oQ.GetVNet(), L"Lan.A.Plant") == 0);
        TF_CHECK(wcscmp(oQ.GetVNetAddr(), L"Root.Svc") == 0);

        const P2Paddr oN(L"Outer:Inner:Root.Svc");          // nested mounts
        TF_CHECK(wcscmp(oN.GetVNet(), L"Outer") == 0);
        TF_CHECK(wcscmp(oN.GetVNetAddr(), L"Inner:Root.Svc") == 0);

        const P2Paddr oP(L"Root.Svc");                      // no qualifier
        TF_CHECK(!oP.HasVNet());
        TF_CHECK(wcscmp(oP.GetVNet(), L"") == 0);
        TF_CHECK(wcscmp(oP.GetVNetAddr(), L"Root.Svc") == 0);

        TF_CHECK(wcscmp(P2Paddr(L"V:").GetVNetAddr(), L"") == 0);
        TF_CHECK(wcscmp(P2Paddr(L":x").GetVNet(), L"") == 0);
    }

    TF_CASE("the qualifier survives copy and assignment (it is the string, not a field)")
    {
        const P2Paddr oQ(L"Lan.A.Plant:Root.Svc");
        P2Paddr oCopy(oQ);
        P2Paddr oAssigned;
        oAssigned = oQ;
        P2Paddr oFromStr;
        oFromStr = L"Lan.A.Plant:Root.Svc";
        TF_CHECK(wcscmp(oCopy.GetVNet(), L"Lan.A.Plant") == 0);
        TF_CHECK(wcscmp(oAssigned.GetVNet(), L"Lan.A.Plant") == 0);
        TF_CHECK(wcscmp(oFromStr.GetVNetAddr(), L"Root.Svc") == 0);
        TF_CHECK(oCopy == oQ);
    }

    TF_CASE("c_name() of a qualified address is its last hop")
    {
        TF_CHECK(wcscmp(P2Paddr(L"Lan.A.Plant:Root.Svc").c_name(), L"Svc") == 0);
    }
}

// ---------------------------------------------------------------------------
// In-memory two-hub delivery
// ---------------------------------------------------------------------------
namespace {

// A hub that signals a caller-supplied event when it dispatches a broadcast.
class SignallingHub : public P2PeerHub
{
public:
    SignallingHub(P2PaddrSTR strAddr, HANDLE hRecvEvent)
        : P2PeerHub(strAddr)
        , m_hRecvEvent(hRecvEvent)
    {}
    virtual ~SignallingHub() {}

protected:
    virtual msgRESULT On_P2PeerBCast(P2PeerMsg* /*pMsg*/) override
    {
        if (m_hRecvEvent) SetEvent(m_hRecvEvent);
        return msgHANDLED;
    }
    virtual msgRESULT On_P2PeerUCast(P2PeerMsg* /*pMsg*/) override
    {
        if (m_hRecvEvent) SetEvent(m_hRecvEvent);
        return msgHANDLED;
    }

private:
    HANDLE m_hRecvEvent;   // not owned
};

} // namespace

static void Test_InMemoryTwoHubDelivery()
{
    TF_CASE("two hubs in one process exchange a broadcast in memory")
    {
        static const P2PaddrSTR kAddrA = L"UnitMesh.HubA";
        static const P2PaddrSTR kAddrB = L"UnitMesh.HubB";

        HANDLE hRecvA = CreateEvent(NULL, FALSE, FALSE, NULL);
        HANDLE hRecvB = CreateEvent(NULL, FALSE, FALSE, NULL);

        SignallingHub oHubA(kAddrA, hRecvA);
        SignallingHub oHubB(kAddrB, hRecvB);

        oHubA.RequireAuth ( false );
        HANDLE hThreadA = oHubA.SpawnHub();
        oHubB.RequireAuth ( false );
        HANDLE hThreadB = oHubB.SpawnHub();
        TF_CHECK(hThreadA != NULL);
        TF_CHECK(hThreadB != NULL);

        if (hThreadA && hThreadB)
        {
            // A -> B and B -> A, injected straight onto each target's pump.
            const wchar_t szToB[] = L"Hello HubB";
            const wchar_t szToA[] = L"Hello HubA";

            PostP2Pmsg(new P2PeerMsg32(kAddrA, kAddrB, P2Pmsg_BCast,
                                       szToB, (P2Psize_t)sizeof(szToB)),
                       oHubB.GetHubID());
            PostP2Pmsg(new P2PeerMsg32(kAddrB, kAddrA, P2Pmsg_BCast,
                                       szToA, (P2Psize_t)sizeof(szToA)),
                       oHubA.GetHubID());

            HANDLE hBoth[2] = { hRecvA, hRecvB };
            DWORD  dwResult = WaitForMultipleObjects(2, hBoth, /*bWaitAll*/ TRUE, 5000);
            TF_CHECK(dwResult == WAIT_OBJECT_0);   // both delivered before timeout
        }

        oHubA.CloseHub();
        oHubB.CloseHub();
        if (hThreadA) { WaitForSingleObject(hThreadA, 3000); CloseHandle(hThreadA); }
        if (hThreadB) { WaitForSingleObject(hThreadB, 3000); CloseHandle(hThreadB); }
        CloseHandle(hRecvA);
        CloseHandle(hRecvB);
    }
}

// ---------------------------------------------------------------------------
// The flat C API's receive sink (p2peerhub_set_sink / _u8)
//
// Everything else in Targetcore_c.h is post-only; these cases pin the half that
// closes the loop, and they do it entirely through the C surface -- create,
// register, spawn, post, observe -- because that is the only surface a Panama or
// PHP-extension consumer has. The message is injected onto the hub's own pump
// (p2peerhub_post_msg with destin == the hub's address), the same in-memory path
// Test_InMemoryTwoHubDelivery uses, so no socket is involved.
//
// Restored 2026-08-14 with the ABI itself. These cases were deleted in 2010b5a
// along with Targetcore_c.*, and e8bfd04 brought the ABI back without them --
// see the header comment on Test_CApiHandleGuards below.
// ---------------------------------------------------------------------------
namespace {

struct SinkCaptureW
{
    HANDLE  hEvent = nullptr;
    LONG    nCalls = 0;
    wstring wsSrc, wsDst, wsId;
    string  sData;
};

struct SinkCaptureU8
{
    HANDLE  hEvent = nullptr;
    LONG    nCalls = 0;
    string  sSrc, sDst, sId, sData;
};

// Both sinks run on the HUB PUMP thread. They fill their capture, then signal --
// the event orders those writes before the test thread's reads.
static int SinkProbeW(void* pvCtx, const wchar_t* pszSrc, const wchar_t* pszDst,
                      const wchar_t* pszId, const void* pvData, int64_t nSize)
{
    SinkCaptureW* pCap = (SinkCaptureW*)pvCtx;
    pCap->wsSrc = pszSrc ? pszSrc : L"";
    pCap->wsDst = pszDst ? pszDst : L"";
    pCap->wsId  = pszId  ? pszId  : L"";
    pCap->sData.assign((const char*)pvData, (size_t)(pvData && nSize > 0 ? nSize : 0));
    InterlockedIncrement(&pCap->nCalls);
    if (pCap->hEvent) SetEvent(pCap->hEvent);
    return 1;   // consumed: skip the compiled map, no undeliverable bounce
}

static int SinkProbeU8(void* pvCtx, const char* pszSrc, const char* pszDst,
                       const char* pszId, const void* pvData, int64_t nSize)
{
    SinkCaptureU8* pCap = (SinkCaptureU8*)pvCtx;
    pCap->sSrc = pszSrc ? pszSrc : "";
    pCap->sDst = pszDst ? pszDst : "";
    pCap->sId  = pszId  ? pszId  : "";
    pCap->sData.assign((const char*)pvData, (size_t)(pvData && nSize > 0 ? nSize : 0));
    InterlockedIncrement(&pCap->nCalls);
    if (pCap->hEvent) SetEvent(pCap->hEvent);
    return 1;
}

} // namespace

static void Test_CApiHubSink()
{
    static const wchar_t szPayload[] = L"sink-probe";
    const unsigned short nPayload    = (unsigned short)sizeof(szPayload);

    TF_CASE("p2peerhub_set_sink hands an inbound message to a C callback")
    {
        SinkCaptureW oCap;
        oCap.hEvent = CreateEvent(NULL, FALSE, FALSE, NULL);

        P2PeerHubHandle hHub = p2peerhub_create(L"UnitMesh.SinkHubW");
        TF_CHECK(hHub != nullptr);
        TF_CHECK_EQ(p2peerhub_set_sink(hHub, SinkProbeW, &oCap), 1);

        // Stage 3 step 8: auth is required by default and an unprovisioned hub
        // will not arm, so this in-process delivery probe says so. It is also
        // the flat-C migration under test - p2peerhub_require_auth exists
        // BECAUSE the default flipped, and without it a C consumer would have
        // had no way through this header to start a hub at all.
        p2peerhub_require_auth(hHub, 0);
        TF_CHECK_EQ(p2peerhub_is_auth_required(hHub), 0);

        void* pvThread = p2peerhub_spawn_hub(hHub);
        TF_CHECK(pvThread != nullptr);
        if (pvThread)
        {
            P2PeerMsgHandle hMsg = p2peermsg_create_full(
                L"UnitMesh.Sender", L"UnitMesh.SinkHubW", L"SinkProbe",
                szPayload, nPayload);
            TF_CHECK(hMsg != nullptr);
            // Ownership passes to the hub; 0 back means posted OK.
            TF_CHECK(p2peerhub_post_msg(hHub, hMsg) == nullptr);

            TF_CHECK(WaitForSingleObject(oCap.hEvent, 5000) == WAIT_OBJECT_0);
            TF_CHECK_EQ((int)oCap.nCalls, 1);
            TF_CHECK(oCap.wsId  == L"SinkProbe");
            TF_CHECK(oCap.wsSrc == L"UnitMesh.Sender");
            // dst is read from the hub, not the message (heap discipline) -- this
            // is the case that proves it still equals the delivered destination.
            // Full address, not the leaf: p2peerhub_get_address returns
            // P2Paddr::c_name() and would say "SinkHubW" here.
            TF_CHECK(oCap.wsDst == L"UnitMesh.SinkHubW");
            TF_CHECK_EQ((int)oCap.sData.size(), (int)nPayload);
            TF_CHECK(oCap.sData.size() == nPayload &&
                     memcmp(oCap.sData.data(), szPayload, nPayload) == 0);
        }

        // Clearing is part of the documented contract (fn = NULL after CloseHub).
        //
        // The WaitForSingleObject here is now BELT AND BRACES, and is kept for
        // what it still proves rather than for what it used to do. CloseHub()
        // joins the thread it spawned since 2026-08-20 (ProductionPlan.md C-4),
        // so this returns immediately - and that IS the assertion: a wait that
        // starts timing out would mean the join was lost. The CloseHandle is
        // not optional and never was. p2peerhub_spawn_hub hands back a handle
        // the caller owns; the hub holds a DUPLICATE for its own join, exactly
        // so that closing this one is not a double close.
        p2peerhub_close_hub(hHub);
        if (pvThread) { WaitForSingleObject((HANDLE)pvThread, 3000); CloseHandle((HANDLE)pvThread); }
        TF_CHECK_EQ(p2peerhub_set_sink(hHub, nullptr, nullptr), 1);
        p2peerhub_destroy(hHub);
        CloseHandle(oCap.hEvent);
    }

    TF_CASE("p2peerhub_set_sink_u8 delivers the same message as UTF-8")
    {
        SinkCaptureU8 oCap;
        oCap.hEvent = CreateEvent(NULL, FALSE, FALSE, NULL);

        P2PeerHubHandle hHub = p2peerhub_create_u8("UnitMesh.SinkHubU8");
        TF_CHECK(hHub != nullptr);
        TF_CHECK_EQ(p2peerhub_set_sink_u8(hHub, SinkProbeU8, &oCap), 1);

        p2peerhub_require_auth(hHub, 0);   // see the wide case above (step 8)

        void* pvThread = p2peerhub_spawn_hub(hHub);
        TF_CHECK(pvThread != nullptr);
        if (pvThread)
        {
            P2PeerMsgHandle hMsg = p2peermsg_create_full_u8(
                "UnitMesh.Sender", "UnitMesh.SinkHubU8", "SinkProbe",
                szPayload, nPayload);
            TF_CHECK(hMsg != nullptr);
            TF_CHECK(p2peerhub_post_msg(hHub, hMsg) == nullptr);

            TF_CHECK(WaitForSingleObject(oCap.hEvent, 5000) == WAIT_OBJECT_0);
            TF_CHECK_EQ((int)oCap.nCalls, 1);
            TF_CHECK(oCap.sId  == "SinkProbe");
            TF_CHECK(oCap.sSrc == "UnitMesh.Sender");
            TF_CHECK(oCap.sDst == "UnitMesh.SinkHubU8");
            // data stays an opaque payload in both variants -- no transcoding.
            TF_CHECK_EQ((int)oCap.sData.size(), (int)nPayload);
            TF_CHECK(oCap.sData.size() == nPayload &&
                     memcmp(oCap.sData.data(), szPayload, nPayload) == 0);
        }

        p2peerhub_close_hub(hHub);
        if (pvThread) { WaitForSingleObject((HANDLE)pvThread, 3000); CloseHandle((HANDLE)pvThread); }
        p2peerhub_destroy(hHub);
        CloseHandle(oCap.hEvent);
    }
}

// ---------------------------------------------------------------------------
// C-ABI handle validation (SECURITY_REVIEW M1)
//
// P2PAddrHandle, P2PeerMsgHandle, P2PeerConWsaHandle and P2PeerHubHandle are all
// `void*`, so before the handle registry landed every entry point static_cast a
// bare pointer and dereferenced it. Four things went wrong there, and these
// cases drive all four: a pointer this API never issued, one it issued and has
// since freed, one of the WRONG KIND, and a perfectly valid one whose underlying
// call throws a P2Pevent across the extern "C" boundary.
//
// Everything below goes through the flat C surface only. That is deliberate:
// it is the whole of what a Panama or PHP consumer can reach, and therefore the
// whole of what anyone who reaches this boundary can drive.
//
// The wild-pointer arm is the one that matters most. 0x1 is not mapped, so any
// implementation that reads through the handle -- including a magic word inside
// a wrapper struct, the design this registry was chosen over -- faults on it.
// Passing means the refusal was decided without a dereference.
//
// WHY THIS BLOCK EXISTS TWICE IN THE HISTORY. It was written in b4401a4 against
// the 54 entry points of the day, deleted in 2010b5a when Targetcore's flat C
// API was deleted, and restored here on 2026-08-14 -- because e8bfd04 restored
// the ABI (now 74 exported entry points, and the surface MSCS_JavaBindings
// downcalls into) WITHOUT restoring these. For that interval the registry and
// the 54-to-74 catch blocks were guards that nothing on either platform
// executed, while Ahtung_Disaster.md's M1 row went on citing this very block as
// the proof they worked. Deleting a test with the code it covers is correct;
// restoring the code without the test is what turned a closed finding back into
// an unverified claim. If the ABI is ever removed again, remove these with it --
// and if it comes back, so do they.
// ---------------------------------------------------------------------------
static void Test_CApiHandleGuards()
{
    TF_CASE("a pointer this API never issued is refused, not dereferenced")
    {
        int nOnStack = 0;
        P2PAddrHandle hStack = (P2PAddrHandle)&nOnStack;      // readable, not a handle
        P2PAddrHandle hWild  = (P2PAddrHandle)(uintptr_t)0x1; // not mapped at all

        TF_CHECK(p2paddr_c_name(hStack) == nullptr);
        TF_CHECK(p2paddr_c_name(hWild)  == nullptr);
        // 1, not 0: "null" is the conservative reading of a refused address --
        // the one that makes a caller stop rather than carry the bad pointer on.
        TF_CHECK_EQ(p2paddr_is_null(hWild),  1);
        TF_CHECK_EQ(p2paddr_is_empty(hWild), 1);
        TF_CHECK_EQ((int)p2paddr_sizeof(hWild), 0);
        // ...whereas a claimed RELATIONSHIP must never come out of a refusal.
        TF_CHECK_EQ(p2paddr_is_child(hWild, L"Any"), 0);
        TF_CHECK_EQ(p2paddr_is_rable(hWild, L"Any"), 0);

        // The other three families answer in their own return shapes.
        TF_CHECK(p2peermsg_get_source((P2PeerMsgHandle)hWild) == nullptr);
        TF_CHECK(p2peermsg_c_name    ((P2PeerMsgHandle)hWild) == nullptr);
        TF_CHECK(p2peermsg_data      ((P2PeerMsgHandle)hWild) == nullptr);
        TF_CHECK_EQ((int)p2peermsg_data_size((P2PeerMsgHandle)hWild), 0);
        TF_CHECK_EQ((int)p2peermsg_priority ((P2PeerMsgHandle)hWild), 0);
        TF_CHECK_EQ(p2peermsg_is_wrapped    ((P2PeerMsgHandle)hWild), 0);
        TF_CHECK(p2peermsg_response_factory((P2PeerMsgHandle)hWild, L"R", nullptr, 0) == nullptr);
        TF_CHECK_EQ((int)p2peerconwsa_get_mode ((P2PeerConWsaHandle)hWild), 0);
        TF_CHECK_EQ(p2peerconwsa_connect       ((P2PeerConWsaHandle)hWild), 0);
        TF_CHECK_EQ(p2peerconwsa_listen        ((P2PeerConWsaHandle)hWild), 0);
        TF_CHECK_EQ((int)p2peerconwsa_get_state((P2PeerConWsaHandle)hWild, 0xFFFFFFFF), 0);
        TF_CHECK(p2peerconwsa_get_address      ((P2PeerConWsaHandle)hWild) == nullptr);
        TF_CHECK_EQ(p2peerconwsa_set_family    ((P2PeerConWsaHandle)hWild, 1), 0);
        TF_CHECK_EQ(p2peerconwsa_get_family    ((P2PeerConWsaHandle)hWild), 0);
        TF_CHECK_EQ((int)p2peerhub_get_hub_id((P2PeerHubHandle)hWild), 0);
        TF_CHECK(p2peerhub_get_address       ((P2PeerHubHandle)hWild) == nullptr);
        TF_CHECK(p2peerhub_spawn_hub         ((P2PeerHubHandle)hWild) == nullptr);
        TF_CHECK_EQ(p2peerhub_create_hub     ((P2PeerHubHandle)hWild, L"X", 1), 0);
        TF_CHECK_EQ(p2peerhub_con_exists     ((P2PeerHubHandle)hWild, L"X"), 0);
        TF_CHECK_EQ(p2peerhub_set_sink       ((P2PeerHubHandle)hWild, nullptr, nullptr), 0);
        TF_CHECK_EQ(p2peerhub_set_sink_u8    ((P2PeerHubHandle)hWild, nullptr, nullptr), 0);

        // The void-returning entry points have no answer to inspect, so the
        // assertion is made after them: the registry is intact and a real handle
        // still works, i.e. surviving these did not cost anything.
        p2peermsg_set_source ((P2PeerMsgHandle)hWild, L"x");
        p2peermsg_set_destin ((P2PeerMsgHandle)hWild, L"x");
        p2peerconwsa_close   ((P2PeerConWsaHandle)hWild);
        p2peerhub_close_hub  ((P2PeerHubHandle)hWild);
        p2peerhub_pause_hub  ((P2PeerHubHandle)hWild);
        p2peerhub_wakeup_hub ((P2PeerHubHandle)hWild);
        p2paddr_destroy      (hWild);
        p2paddr_destroy      (hStack);
        p2peermsg_destroy    ((P2PeerMsgHandle)hWild);
        p2peerhub_destroy    ((P2PeerHubHandle)hWild);
        p2peerconwsa_destroy ((P2PeerConWsaHandle)hWild);

        P2PAddrHandle hReal = p2paddr_create_str(L"M1Suite.Real");
        TF_CHECK(hReal != nullptr);
        TF_CHECK(p2paddr_c_name(hReal) != nullptr);
        TF_CHECK_EQ(p2paddr_is_null(hReal), 0);
        p2paddr_destroy(hReal);

        // NULL is the degenerate bogus handle and gets the same answers.
        TF_CHECK(p2paddr_c_name(nullptr) == nullptr);
        TF_CHECK_EQ(p2paddr_is_null(nullptr), 1);
        p2paddr_destroy(nullptr);
    }

    // The family setter is the one place an FFI int becomes a kernel enum, so
    // the range check is the case: an out-of-range value must leave the family
    // as it was rather than reach SocketFamily() as "not IPv6".  No socket is
    // opened -- p2p_ipv6 measures what each family does on the wire.
    TF_CASE("set_family records 0..2 and refuses anything else")
    {
        P2PeerConWsaHandle hSvc = p2peerconwsa_service_factory(L"M1Suite.Fam", 7899);
        TF_CHECK(hSvc != nullptr);
        TF_CHECK_EQ(p2peerconwsa_get_family(hSvc), 0);       // IPv4 by default
        TF_CHECK_EQ(p2peerconwsa_set_family(hSvc, 1), 1);
        TF_CHECK_EQ(p2peerconwsa_get_family(hSvc), 1);
        TF_CHECK_EQ(p2peerconwsa_set_family(hSvc, 2), 1);
        TF_CHECK_EQ(p2peerconwsa_get_family(hSvc), 2);
        TF_CHECK_EQ(p2peerconwsa_set_family(hSvc, 3),  0);
        TF_CHECK_EQ(p2peerconwsa_set_family(hSvc, -1), 0);
        TF_CHECK_EQ(p2peerconwsa_get_family(hSvc), 2);       // untouched by either
        TF_CHECK_EQ(p2peerconwsa_set_family(hSvc, 0), 1);
        TF_CHECK_EQ(p2peerconwsa_get_family(hSvc), 0);
        p2peerconwsa_destroy(hSvc);

        // A client's family starts from what it dials: a v6 literal can only be
        // reached over IPv6, a name or a dotted quad keeps the IPv4 default.
        P2PeerConWsaHandle hCli = p2peerconwsa_client_factory(L"M1Suite.Fam", L"::1", 7899);
        TF_CHECK(hCli != nullptr);
        TF_CHECK_EQ(p2peerconwsa_get_family(hCli), 1);
        TF_CHECK_EQ(p2peerconwsa_set_family(hCli, 2), 1);    // and the caller still decides
        TF_CHECK_EQ(p2peerconwsa_get_family(hCli), 2);
        p2peerconwsa_destroy(hCli);

        hCli = p2peerconwsa_client_factory(L"M1Suite.Fam", L"fe80::1%1", 7899);
        TF_CHECK_EQ(p2peerconwsa_get_family(hCli), 1);       // a zone index is still v6
        p2peerconwsa_destroy(hCli);
        hCli = p2peerconwsa_client_factory(L"M1Suite.Fam", L"127.0.0.1", 7899);
        TF_CHECK_EQ(p2peerconwsa_get_family(hCli), 0);
        p2peerconwsa_destroy(hCli);
        hCli = p2peerconwsa_client_factory(L"M1Suite.Fam", L"localhost", 7899);
        TF_CHECK_EQ(p2peerconwsa_get_family(hCli), 0);
        p2peerconwsa_destroy(hCli);
    }

    TF_CASE("a destroyed handle is refused, and destroying it twice is a no-op")
    {
        P2PAddrHandle hAddr = p2paddr_create_str(L"M1Suite.Dangle");
        TF_CHECK(hAddr != nullptr);
        TF_CHECK(p2paddr_c_name(hAddr) != nullptr);

        p2paddr_destroy(hAddr);

        // The pointer VALUE is unchanged and still non-NULL -- this is exactly
        // the use-after-free a C caller writes by accident. What changed is that
        // the registry no longer knows it, and nothing below reads through it.
        TF_CHECK(p2paddr_c_name(hAddr) == nullptr);
        TF_CHECK_EQ(p2paddr_is_null(hAddr),  1);
        TF_CHECK_EQ((int)p2paddr_sizeof(hAddr), 0);

        p2paddr_destroy(hAddr);            // the double free, now a no-op
        TF_CHECK(p2paddr_c_name(hAddr) == nullptr);
    }

    TF_CASE("a destroyed message handle is refused by every message accessor")
    {
        P2PeerMsgHandle hMsg = p2peermsg_create_msgid(L"M1Dangle");
        TF_CHECK(hMsg != nullptr);
        TF_CHECK(p2peermsg_c_name(hMsg) != nullptr);

        p2peermsg_destroy(hMsg);

        TF_CHECK(p2peermsg_c_name(hMsg)     == nullptr);
        TF_CHECK(p2peermsg_get_source(hMsg) == nullptr);
        TF_CHECK(p2peermsg_get_destin(hMsg) == nullptr);
        TF_CHECK(p2peermsg_data(hMsg)       == nullptr);
        TF_CHECK_EQ((int)p2peermsg_sizeof(hMsg), 0);
        TF_CHECK(p2peermsg_response_factory(hMsg, L"R", nullptr, 0) == nullptr);
        TF_CHECK(p2peermsg_redirect_factory(hMsg, L"M1Suite.Other") == nullptr);
        p2peermsg_destroy(hMsg);
    }

    TF_CASE("a handle of the wrong type is refused, and the object survives it")
    {
        P2PeerMsgHandle hMsg = p2peermsg_create_msgid(L"M1Type");
        TF_CHECK(hMsg != nullptr);

        // The same bytes, offered to the other three families. All four handle
        // typedefs are void*, so this COMPILES -- which is the hole. Before the
        // registry each of these ran a P2Paddr / P2PeerHub / P2PeerConWsa method
        // over a P2PeerMsg's memory.
        TF_CHECK(p2paddr_c_name((P2PAddrHandle)hMsg) == nullptr);
        TF_CHECK_EQ(p2paddr_is_null((P2PAddrHandle)hMsg), 1);
        TF_CHECK_EQ(p2paddr_is_child((P2PAddrHandle)hMsg, L"A"), 0);
        TF_CHECK_EQ((int)p2peerhub_get_hub_id((P2PeerHubHandle)hMsg), 0);
        TF_CHECK(p2peerhub_get_address((P2PeerHubHandle)hMsg) == nullptr);
        TF_CHECK(p2peerhub_spawn_hub((P2PeerHubHandle)hMsg)   == nullptr);
        TF_CHECK_EQ(p2peerconwsa_connect((P2PeerConWsaHandle)hMsg), 0);
        TF_CHECK_EQ((int)p2peerconwsa_get_mode((P2PeerConWsaHandle)hMsg), 0);

        // A wrong-type DESTROY is the dangerous one: it would run some other
        // class's destructor over a live object. The message must come through
        // all three of these unharmed.
        p2paddr_destroy      ((P2PAddrHandle)hMsg);
        p2peerhub_destroy    ((P2PeerHubHandle)hMsg);
        p2peerconwsa_destroy ((P2PeerConWsaHandle)hMsg);

        const wchar_t* pszName = p2peermsg_c_name(hMsg);
        TF_CHECK(pszName != nullptr);
        TF_CHECK(pszName != nullptr && wcscmp(pszName, L"M1Type") == 0);
        p2peermsg_destroy(hMsg);
    }

    TF_CASE("the registry still says yes to the right type")
    {
        // The mirror of the case above, and the reason it is worth writing: a
        // guard that refuses everything would pass every check so far.
        P2PeerHubHandle hHub = p2peerhub_create(L"M1Suite.TypeHub");
        TF_CHECK(hHub != nullptr);
        TF_CHECK(p2peerhub_get_address(hHub) != nullptr);
        TF_CHECK_EQ(p2peerhub_set_sink(hHub, nullptr, nullptr), 1);

        // ...and it is still not a message or an address.
        TF_CHECK(p2peermsg_c_name((P2PeerMsgHandle)hHub) == nullptr);
        TF_CHECK(p2paddr_c_name((P2PAddrHandle)hHub)     == nullptr);

        p2peerhub_destroy(hHub);
        TF_CHECK(p2peerhub_get_address(hHub) == nullptr);
    }

    TF_CASE("a throw from the kernel is reported, not unwound across the C ABI")
    {
        // Every handle in this case is VALID. A hub that was created but never
        // spawned has pump ID 0, and PostP2Pmsg answers an unknown pump by
        // throwing P2Pevent (P2Pwin32.cpp:4800-4808). This is the half of M1
        // that handle validation alone does not touch: before the catch went on
        // every entry point, a C++ exception unwound out of an extern "C"
        // function and took the process with it.
        static const wchar_t szPayload[] = L"m1-throw";

        P2PeerHubHandle hHub = p2peerhub_create(L"M1Suite.NeverSpawned");
        TF_CHECK(hHub != nullptr);
        P2PeerMsgHandle hMsg = p2peermsg_create_full(
            L"M1Suite.Sender", L"M1Suite.NeverSpawned", L"M1Throw",
            szPayload, (unsigned short)sizeof(szPayload));
        TF_CHECK(hMsg != nullptr);

        // Non-NULL is the header's "not delivered", and the handle comes back.
        TF_CHECK(p2peerhub_post_msg(hHub, hMsg) == hMsg);

        // The failed post still CONSUMED the message -- PostP2Pmsg wraps it in an
        // owning P2PeerMsgSP before its first check -- so the registry forgot it
        // at the call. That is what turns the tidy-up a caller naturally writes
        // after a failure into a no-op instead of a double free.
        TF_CHECK(p2peermsg_c_name(hMsg) == nullptr);
        p2peermsg_destroy(hMsg);

        p2peerhub_destroy(hHub);
    }
}

// ---------------------------------------------------------------------------
// The flat C API's named pipes (Targetcore 4.1.0): what is refused before a
// connection exists. p2p_capipipe carries traffic over one.
// ---------------------------------------------------------------------------
static void Test_CApiPipeGuards()
{
    TF_CASE("p2peerconpipe factories take a local pipe name and nothing else")
    {
        static const wchar_t* const apszBad[] = {
            L"", L"MyApp", L"\\\\.\\pipe\\", L"\\\\.\\pipe",
            L"\\\\server\\pipe\\MyApp", L"\\\\localhost\\pipe\\MyApp",
            L"\\\\.\\pipe\\a\\b", L"\\\\.\\pipe\\a/b",
            L"\\\\.\\pipe\\..\\UNC\\host\\pipe\\x", L"C:\\pipe\\MyApp" };
        for (const wchar_t* psz : apszBad)
        {
            TF_CHECK(p2peerconpipe_client_factory (L"PipeSuite.X", psz) == nullptr);
            TF_CHECK(p2peerconpipe_service_factory(L"PipeSuite.X", psz) == nullptr);
        }
        const std::wstring sMax = L"\\\\.\\pipe\\" + std::wstring(247, L'n');   // 256 in all
        P2PeerConPipeHandle hMax = p2peerconpipe_client_factory(L"PipeSuite.X", sMax.c_str());
        TF_CHECK(hMax != nullptr);
        p2peerconpipe_destroy(hMax);
        TF_CHECK(p2peerconpipe_client_factory(L"PipeSuite.X", (sMax + L"n").c_str()) == nullptr);

        TF_CHECK(p2peerconpipe_client_factory (nullptr, L"\\\\.\\pipe\\MyApp") == nullptr);
        TF_CHECK(p2peerconpipe_service_factory(L"PipeSuite.X", nullptr)          == nullptr);
        TF_CHECK(p2peerconpipe_client_factory_u8 (nullptr, "\\\\.\\pipe\\MyApp") == nullptr);
        TF_CHECK(p2peerconpipe_service_factory_u8("PipeSuite.X", nullptr)        == nullptr);
        TF_CHECK(p2peerconpipe_client_factory_u8 ("PipeSuite.X", "\\\\server\\pipe\\MyApp") == nullptr);
    }

    TF_CASE("p2peerconpipe_set_sddl: service only, and only a string that restricts")
    {
        P2PeerConPipeHandle hSvc = p2peerconpipe_service_factory(L"PipeSuite.*", L"\\\\.\\pipe\\PipeSuite");
        P2PeerConPipeHandle hCli = p2peerconpipe_client_factory_u8("PipeSuite.S", "//./pipe/PipeSuite");
        TF_CHECK(hSvc != nullptr);
        TF_CHECK(hCli != nullptr);
#ifdef _WIN32
        const int nGood = 1;
#else
        const int nGood = 0;                 // nothing there would honour it
#endif
        const wchar_t* pszGood = L"D:P(A;;FA;;;SY)(A;;FA;;;OW)(A;;GRGW;;;IU)";
        TF_CHECK_EQ(p2peerconpipe_set_sddl   (hSvc, pszGood), nGood);
        TF_CHECK_EQ(p2peerconpipe_set_sddl_u8(hSvc, "D:P(A;;FA;;;OW)"), nGood);
        TF_CHECK_EQ(p2peerconpipe_set_sddl   (hCli, pszGood), 0);
        TF_CHECK_EQ(p2peerconpipe_set_sddl   (hSvc, nullptr), 0);
        TF_CHECK_EQ(p2peerconpipe_set_sddl_u8(hSvc, nullptr), 0);
        TF_CHECK_EQ(p2peerconpipe_set_sddl   (hSvc, L""), 0);
        TF_CHECK_EQ(p2peerconpipe_set_sddl   (hSvc, L"everyone please"), 0);
        // Both PARSE, and to Windows both mean full access for everyone
        TF_CHECK_EQ(p2peerconpipe_set_sddl   (hSvc, L"O:SY"), 0);
        TF_CHECK_EQ(p2peerconpipe_set_sddl   (hSvc, L"D:NO_ACCESS_CONTROL"), 0);
        p2peerconpipe_destroy(hSvc);
        p2peerconpipe_destroy(hCli);
        TF_CHECK_EQ(p2peerconpipe_set_sddl(hSvc, pszGood), 0);   // destroyed
        p2peerconpipe_destroy(hSvc);                             // twice: a no-op
        p2peerconpipe_destroy(nullptr);
    }

    TF_CASE("a pipe handle is not a socket handle; a posted one is the hub's")
    {
        const std::wstring sPipe = L"\\\\.\\pipe\\PipeSuite_"
                                 + std::to_wstring((unsigned long)GetCurrentProcessId());
        P2PeerConPipeHandle hPipe = p2peerconpipe_service_factory(L"PipeSuite.*", sPipe.c_str());
        P2PeerConWsaHandle  hWsa  = p2peerconwsa_service_factory(L"PipeSuite.*", 7899);
        TF_CHECK(hPipe != nullptr);
        TF_CHECK(hWsa  != nullptr);
        TF_CHECK_EQ(p2peerconwsa_get_mode(hPipe), 0);
        TF_CHECK_EQ(p2peerconwsa_listen(hPipe), 0);
        TF_CHECK_EQ(p2peerconpipe_set_sddl(hWsa, L"D:P(A;;FA;;;OW)"), 0);
        p2peerconwsa_destroy(hPipe);                             // wrong kind: refused
        p2peerconpipe_destroy(hWsa);
        TF_CHECK_EQ(p2peerconwsa_get_mode(hWsa), 2);             // both still there

        // A hub that is not running refuses the connection and the caller keeps it
        P2PeerHubHandle hHub = p2peerhub_create(L"PipeSuite.Hub");
        p2peerhub_require_auth(hHub, 0);
        TF_CHECK_EQ(p2peerhub_post_con(hHub, hPipe, 0), 0);
        TF_CHECK_EQ(p2peerhub_post_con(hHub, nullptr, 0), 0);
        TF_CHECK_EQ(p2peerhub_post_con(hHub, hHub, 0), 0);

        void* pvThread = p2peerhub_spawn_hub(hHub);
        TF_CHECK(pvThread != nullptr);
        TF_CHECK_EQ(p2peerhub_post_con(hHub, hPipe, 0), 1);      // still valid, so it was kept
        TF_CHECK_EQ(p2peerconpipe_set_sddl(hPipe, L"D:P(A;;FA;;;OW)"), 0);
        p2peerconpipe_destroy(hPipe);                            // the hub's now: refused
        TF_CHECK_EQ(p2peerhub_post_con(hHub, hPipe, 0), 0);
        p2peerhub_close_hub(hHub);
        if (pvThread) CloseHandle((HANDLE)pvThread);
        p2peerhub_destroy(hHub);
        p2peerconwsa_destroy(hWsa);
    }
}

// ---------------------------------------------------------------------------
// The undeliverable cascade
//
// P2PeerTarget::RouteP2PeerMsg is the framework's undeliverable fallback: it
// manufactures a P2Pmsg_Exception WRAPPING the whole message and posts it back
// with the addresses swapped. The exception goes to the original SOURCE - so if
// that address is also unroutable, the exception is undeliverable in its turn,
// and the same code manufactures another one wrapping IT.
//
// That loop runs on the hub's own pump thread and each lap embeds the previous
// message's entire IOMAGE as a BLOB16, so it grows as it spins. It was watched
// doing exactly this during the p2p_sealhop Linux failure - 2048, 5856, 14713,
// 35890 bytes - and the only thing that ever stopped it was the 64K message
// heap throwing (P2PeerHub.cpp records the sizes at the ring-pointer fix that
// removed the TRIGGER; the loop itself was left uncapped).
//
// The rule that caps it: an exception that cannot be delivered has nobody left
// to tell. Both endpoints have been proven unroutable by then - the first by
// the message, the second by the exception - so a third message is addressed to
// no one by construction. It is dropped and logged instead.
//
// Without the fix this case does not fail by a margin: re-measured with the cap
// disabled, m_nRouted reached 4736 in the 1.5 s below and both checks failed.
//
// What the cascade DOES has changed since session 33, though, and the case is
// worth reading with that in mind. MAX_P2PmsgWrapEmbed now elides the embedded
// body once the wrap passes the bound, so the growth stops on its own: 2040,
// 4875, 9091, 13307, 17523, then a fixed 8280 / 12496 / 16712 cycle that never
// ends. The 64 KB heap throw that used to terminate the loop no longer happens.
// A cascade that killed itself in three laps now spins quietly forever, so the
// cap in RouteP2PeerMsg is doing MORE work than when it was written, not less.
// ---------------------------------------------------------------------------
namespace {

// A hub with no connections at all, so every message it is asked to ROUTE is
// undeliverable by construction. PeekP2PeerMsg is the hook P2PeerHub calls on
// each routed message before it scans for a connection, which makes it an exact
// counter of cascade laps.
class CascadeHub : public P2PeerHub
{
public:
    CascadeHub(P2PaddrSTR strAddr)
        : P2PeerHub(strAddr), m_nRouted(0), m_nMaxSize(0)
    {}
    virtual ~CascadeHub() {}

    virtual msgRESULT PeekP2PeerMsg(P2PeerMsg* pMsg) override
    {
        if (pMsg)
        {
            ++m_nRouted;

            // Measure the IMAGE, not Sizeof().
            // NOTES: P2Psize_t is 32-bit now, so Sizeof() no longer wraps at
            //        64 KB - it used to be an unsigned short and reported a
            //        runaway as a SMALL number (a 66292-byte message measured
            //        756 through it), which made a size bound built on it read
            //        green exactly when the thing it guarded had happened, and
            //        64 KB is where this cascade was heading
            //      : The image is still the right thing to measure. Sizeof()
            //        counts the message's heap footprint; P2PiomageSize() is
            //        the byte count that actually goes on the wire - the same
            //        number MAX_P2PmsgWrapEmbed and P2Peerio::m_dwMaxRecvSize
            //        are compared against
            //      : Preparing the image here is safe and does not copy. With
            //        the full mask PrepareP2Piomage() aliases the message's own
            //        heap block rather than building a replica, and
            //        ReleaseP2Piomage() then only drops that alias. Nothing has
            //        prepared an image by the time a hub peeks at a message it
            //        is about to route, which is what the ASSERT inside
            //        PrepareP2Piomage checks
            UINT nImage = 0;
            try
            {
                pMsg->PrepareP2Piomage(~(DWORD)0);
                nImage = pMsg->P2PiomageSize();
                pMsg->ReleaseP2Piomage();
            }
            catch (...)
            {
                // A message too broken to image is not a size observation, and
                // a measuring hook must not change what the hub does next.
                pMsg->ReleaseP2Piomage();
                nImage = 0;
            }

            UINT nSeen = m_nMaxSize.load();
            while (nImage > nSeen && !m_nMaxSize.compare_exchange_weak(nSeen, nImage))
                ;
        }
        return msgCONTINUE;
    }

    std::atomic<int>  m_nRouted;
    std::atomic<UINT> m_nMaxSize;
};

} // namespace

static void Test_UndeliverableCascade()
{
    TF_CASE("an undeliverable exception does not spawn another one")
    {
        static const P2PaddrSTR kHub = L"Cascade.Hub";

        CascadeHub oHub(kHub);
        oHub.RequireAuth ( false );
        HANDLE     hThread = oHub.SpawnHub();
        TF_CHECK(hThread != NULL);

        if (hThread)
        {
            // Neither address exists and the hub has no connections, so the
            // seed is undeliverable AND so is the exception raised about it.
            const wchar_t szPayload[] = L"cascade seed";
            PostP2Pmsg(new P2PeerMsg32(L"Cascade.Src", L"Cascade.Dst",
                                       P2Pmsg_BCast, szPayload,
                                       (P2Psize_t)sizeof(szPayload)),
                       oHub.GetHubID());

            // Long enough for a runaway to be unmistakable: the observed
            // cascade passed 35 KB in four laps.
            Sleep(1500);

            // The seed, then the one exception about it. Nothing after that.
            // Measured without the fix: 3 laps, and the third one dies inside
            // the allocator - "Attempt to exceed maximum P2PmsgHeap size of
            // 65535 bytes" - so a ~100-byte seed costs the hub 64 KB and an
            // uncontrolled throw on its own pump thread.
            TF_CHECK_EQ(oHub.m_nRouted.load(), 2);

            // ...and no lap wrapped a wrap. The exception carries the seed and
            // the event text, so it is larger than the seed - measured at 4875
            // image bytes, the SAME on both platforms - but nothing carries the
            // exception. (The image is a wire byte count, not a sizeof, so it
            // does not move with wchar_t. That was measured, not assumed.)
            //
            // The bound sits between that and the first lap that would wrap it.
            // Measured with the cap in RouteP2PeerMsg disabled, image bytes per
            // lap: 2040, 4875, 9091, 13307, 17523, then a fixed 8280 / 12496 /
            // 16712 cycle that repeats for as long as the hub lives. So 8192
            // fails on lap 3 - the first amplifying lap - with 68% headroom
            // over what a healthy run actually produces.
            //
            // It used to be 16384, measured through Sizeof(). Two reasons that
            // was weaker than it read. Sizeof() returned a 16-bit P2Psize_t
            // back then, so it wrapped at 64 KB and reported a runaway as a
            // small number - see the hook above; P2Psize_t is 32-bit now, but
            // the image is still the number that matters here. And 16384 clears
            // the cycle's 16712 by so little that it was catching the cascade
            // five laps in, not one.
            TF_CHECK(oHub.m_nMaxSize.load() < 8192);
        }

        oHub.CloseHub();
        if (hThread) { WaitForSingleObject(hThread, 3000); CloseHandle(hThread); }
    }
}

// ---------------------------------------------------------------------------
// A window swap that cannot be posted
//
// A handler moves a message to a window's thread by returning
// P2PeerContextSwap(hWnd, nMsg); SwapContextP2Pmsg then PostMessage's the
// P2Pmsg to the window. It used to ignore the result and drop its pointer
// either way, so a destroyed window, or a thread whose queue was full, lost
// the message silently and leaked it (TargetcoreMFC/UiBinding.md, 4.1 and
// plan step 4). Now a failed post leaves the P2Pmsg with DispatchP2Pmsg,
// which releases it, and the source gets P2Pevent_UNDELIVERABLE.
//
// The window here is created and destroyed before the message is sent, so
// the post fails with ERROR_INVALID_WINDOW_HANDLE every time. Windows only:
// off Windows PostMessage is a stub that always succeeds (p2ptypes.h).
// ---------------------------------------------------------------------------
#ifdef _WIN32
namespace {

const wchar_t kSwapProbeId[] = L"SwapProbe";

class SwapProbe : public P2PeerTarget
{
public:
    HWND              m_hDead   = nullptr;
    std::atomic<int>  m_nAsked  { 0 };
    std::atomic<int>  m_nReports{ 0 };
    std::atomic<long> m_hrLast  { 0 };

    virtual msgRESULT
      On_P2PeerMsg ( P2PaddrSTR, UINT, P2Pmsg_t, P2PeerMsg *pMsg, void *
                   , P2P_MSGHANDLERINFO * ) override
    {
        if ( !pMsg || !pMsg->c_name() )
          return msgCONTINUE;
        if ( wcscmp ( pMsg->c_name(), kSwapProbeId ) == 0 )
        {
          ++m_nAsked;
          return P2PeerContextSwap ( m_hDead, WM_APP_P2PeerTarget );
        }
        if ( pMsg->Map_MatchName ( P2Pmsg_Exception ) )
        {
          P2Pevent *pEVT = pMsg->ExtractP2Pevent ( );
          if ( pEVT )
          {
            m_hrLast = (long)pEVT->GetHRESULT ( );
            pEVT->Cancel ( false );
          }
          ++m_nReports;
          return msgHANDLED;
        }
        return msgCONTINUE;
    }
};

} // namespace

static void Test_SwapToDeadWindow()
{
    TF_CASE("a swap to a destroyed window is reported undeliverable and does not leak")
    {
        static const P2PaddrSTR kHub = L"SwapDead.Hub";

        SwapProbe oProbe;
        oProbe.m_hDead = ::CreateWindowExW ( 0, L"STATIC", L"", 0, 0, 0, 0, 0
                                           , HWND_MESSAGE, nullptr, nullptr, nullptr );
        TF_CHECK(oProbe.m_hDead != nullptr);
        if ( oProbe.m_hDead )
          ::DestroyWindow ( oProbe.m_hDead );
        TF_CHECK(!::IsWindow ( oProbe.m_hDead ));

        P2PeerHub oHub ( kHub );
        oHub.RequireAuth      ( false );
        oHub.RequireSeal      ( false );
        oHub.RequireRelayAuth ( false );
        oHub.RegisterTarget   ( &oProbe, -1 );
        HANDLE hThread = oHub.SpawnHub ( );
        TF_CHECK(hThread != NULL);

        auto WaitFor = [ ]( std::function<bool()> fnDone )
        {
            for ( int i = 0; i < 500 && !fnDone(); i++ )
              Sleep ( 10 );
            return fnDone ( );
        };
        auto Send = [&]( )
        {
            const wchar_t szPayload[] = L"to a dead window";
            oProbe.PostP2PeerMsg ( new P2PeerMsg32 ( kHub, kHub, kSwapProbeId, szPayload
                                                   , (P2Psize_t)sizeof(szPayload) ) );
        };

        if ( hThread )
        {
            // Twice: the first warms whatever the kernel creates lazily, and
            // the second is measured. Both must be reported.
            Send ( );
            TF_CHECK(WaitFor ( [&]{ return oProbe.m_nReports >= 1; } ));
            Sleep ( 100 );

            // NOTES: Measured on the debug CRT heap, not g_P2PeerMsgInstances.
            //        That counter is not balanced: it already reads below zero
            //        (it wraps to 4294967290) by the time this case runs, so
            //        some path decrements it without incrementing, and equality
            //        across one message proves nothing either way.
#if defined(_MSC_VER) && defined(_DEBUG)
            _CrtMemState oBefore, oAfter, oDiff;
            _CrtMemCheckpoint ( &oBefore );
#endif
            Send ( );
            TF_CHECK(WaitFor ( [&]{ return oProbe.m_nReports >= 2; } ));
            Sleep ( 100 );                       // let the report be released
#if defined(_MSC_VER) && defined(_DEBUG)
            _CrtMemCheckpoint ( &oAfter );
            long long nBlocks = 0;
            if ( _CrtMemDifference ( &oDiff, &oBefore, &oAfter ) )
            {
              nBlocks = (long long)oDiff.lCounts[_NORMAL_BLOCK] + oDiff.lCounts[_CLIENT_BLOCK];
              if ( nBlocks > 0 )
                printf ( "    heap grew by %lld block(s), %lld byte(s)\n", nBlocks
                       , (long long)oDiff.lSizes[_NORMAL_BLOCK] + oDiff.lSizes[_CLIENT_BLOCK] );
            }
            TF_CHECK(nBlocks <= 0);              // the unposted message was released
#endif

            TF_CHECK_EQ(oProbe.m_nAsked.load(), 2);
            TF_CHECK_EQ(oProbe.m_nReports.load(), 2);
            TF_CHECK_EQ(oProbe.m_hrLast.load(), (long)P2Pevent_UNDELIVERABLE);
        }

        oHub.RemoveTarget ( &oProbe );
        oHub.CloseHub ( );
        if ( hThread ) { WaitForSingleObject ( hThread, 3000 ); CloseHandle ( hThread ); }
    }
}
#endif // _WIN32

// ---------------------------------------------------------------------------
// p2pcng crypto primitives: HMAC/HKDF/AES-GCM/ECDH/ECDSA known-answer tests.
//
// SelfTest() carries published KATs (RFC 4231, RFC 5869), an OpenSSL-generated
// ECDSA P-256 vector, and the identity-isolation check the peer-authentication
// design rests on. Until now nothing on Windows called it: the only caller is
// crypto_kat, which is registered Linux-only because it compiles the OpenSSL
// backend TU directly. So the Windows backend's KATs existed and never ran.
// This is that gap closed - one line, and the vectors start earning their keep.
static void Test_CryptoSelfTest()
{
    TF_CHECK(p2pcng::SelfTest());
}

// ---------------------------------------------------------------------------
// Identity storage: an EcdsaP256 key that survives a restart.
//
// StoreSelfTest() carries the full battery (round-trip, corruption, truncation,
// version, exclusive create, allow-list). The cases below are the ones worth
// stating out loud at suite level, and the DPAPI one is checked HERE through
// plain Win32 file reads rather than through the store's own reader - the
// question "is the key actually protected on disk" should not be answered by
// the component under test.
static std::string IdTempPath(const char* pszLeaf)
{
    char szDir[MAX_PATH + 1] = { 0 };
    DWORD n = GetTempPathA(MAX_PATH, szDir);
    if (n == 0 || n > MAX_PATH) strcpy_s(szDir, ".\\");
    char szOut[MAX_PATH + 64];
    sprintf_s(szOut, "%sp2pid_suite_%s_%lu.tmp", szDir, pszLeaf,
              (unsigned long)GetCurrentProcessId());
    return std::string(szOut);
}

static bool IdReadRaw(const std::string& sPath, std::vector<unsigned char>& vOut)
{
    HANDLE h = CreateFileA(sPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER li;
    bool bOk = (GetFileSizeEx(h, &li) != FALSE) && li.QuadPart > 0 &&
               li.QuadPart < 1024 * 1024;
    if (bOk)
    {
        vOut.assign((size_t)li.QuadPart, 0);
        DWORD cbRead = 0;
        bOk = (ReadFile(h, vOut.data(), (DWORD)vOut.size(), &cbRead, nullptr) != FALSE) &&
              cbRead == vOut.size();
    }
    CloseHandle(h);
    return bOk;
}

static void Test_IdentityStore()
{
    TF_CASE("the identity store passes its own battery")
    {
        TF_CHECK(p2pcng::StoreSelfTest());
    }

    const std::string sId = IdTempPath("id");
    DeleteFileA(sId.c_str());

    unsigned char pubOrig[p2pcng::kEcdsaPubLen] = { 0 };
    unsigned char privOrig[p2pcng::kEcdsaPrivLen] = { 0 };

    TF_CASE("a saved identity signs as the same peer after being loaded back")
    {
        p2pcng::EcdsaP256 oKey;
        TF_CHECK(oKey.Generate());
        TF_CHECK(oKey.ExportPublic(pubOrig));
        TF_CHECK(oKey.ExportPrivate(privOrig));
        TF_CHECK_EQ(p2pcng::SaveIdentity(sId.c_str(), oKey), p2pcng::IdOk);

        p2pcng::EcdsaP256 oBack;
        TF_CHECK_EQ(p2pcng::LoadIdentity(sId.c_str(), oBack), p2pcng::IdOk);

        const char msg[] = "restart survived";
        unsigned char sig[p2pcng::kEcdsaSigLen];
        TF_CHECK(oBack.Sign((const unsigned char*)msg, sizeof(msg) - 1, sig));

        p2pcng::EcdsaP256 oVerify;
        TF_CHECK(oVerify.ImportPublic(pubOrig));
        TF_CHECK(oVerify.Verify((const unsigned char*)msg, sizeof(msg) - 1, sig));
    }

    TF_CASE("the private scalar is not on disk in the clear (DPAPI machine scope)")
    {
        std::vector<unsigned char> vFile;
        TF_CHECK(IdReadRaw(sId, vFile));
        if (vFile.size() > p2pcng::kIdHeaderLen)
        {
            // Header: protection field at offset 10.
            unsigned int nProtect = (unsigned int)vFile[10] |
                                    ((unsigned int)vFile[11] << 8);
#ifdef _WIN32
            // DPAPI machine scope, and the 32-byte scalar d (privOrig + 64)
            // must appear nowhere in the file.
            TF_CHECK_EQ(nProtect, (unsigned int)p2pcng::IdProtect_DpapiMachine);
            bool bClear = false;
            for (size_t i = 0; i + 32 <= vFile.size(); i++)
                if (memcmp(&vFile[i], privOrig + 64, 32) == 0) { bClear = true; break; }
            TF_CHECK(!bClear);
#else
            // POSIX has no DPAPI, so IdProtect_Default resolves to none+0600 and
            // the scalar IS on disk in the clear - the file MODE is the
            // protection. Asserting the Windows shape here would assert that the
            // port is something it deliberately is not, so this checks what
            // actually has to hold: the container declares its protection
            // honestly, and the mode is 0600 and nothing wider.
            TF_CHECK_EQ(nProtect, (unsigned int)p2pcng::IdProtect_None);
            struct stat stId {};
            TF_CHECK(::stat(sId.c_str(), &stId) == 0);
            TF_CHECK_EQ((unsigned int)(stId.st_mode & 0777), 0600u);
#endif

            // Sanity: the search WOULD find the scalar if it were there - so the
            // check above is a real check and not a tautology.
            std::vector<unsigned char> vPlant = vFile;
            vPlant.insert(vPlant.end(), privOrig + 64, privOrig + 96);
            bool bFound = false;
            for (size_t i = 0; i + 32 <= vPlant.size(); i++)
                if (memcmp(&vPlant[i], privOrig + 64, 32) == 0) { bFound = true; break; }
            TF_CHECK(bFound);
        }
    }

    TF_CASE("a corrupted identity file is refused, not loaded")
    {
        std::vector<unsigned char> vFile;
        TF_CHECK(IdReadRaw(sId, vFile));

        const std::string sBad = IdTempPath("bad");
        vFile[p2pcng::kIdHeaderLen] ^= 0x01;
        HANDLE h = CreateFileA(sBad.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        TF_CHECK(h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE)
        {
            DWORD cbWrote = 0;
            WriteFile(h, vFile.data(), (DWORD)vFile.size(), &cbWrote, nullptr);
            CloseHandle(h);

#ifndef _WIN32
            // The store checks the file MODE before it checks the contents, so
            // off Windows a freshly created 0644 file is refused as too
            // permissive and never reaches the digest - which would make this
            // case pass or fail for the wrong reason. Tighten it first so what
            // is being tested really is the integrity check.
            TF_CHECK(::chmod(sBad.c_str(), S_IRUSR | S_IWUSR) == 0);
#endif
            p2pcng::EcdsaP256 oKey;
            TF_CHECK_EQ(p2pcng::LoadIdentity(sBad.c_str(), oKey),
                        p2pcng::IdErrIntegrity);
        }
        DeleteFileA(sBad.c_str());
    }

    TF_CASE("an allow-list entry round-trips to the public key it was written with")
    {
        const std::string sAllow = IdTempPath("allow");
        DeleteFileA(sAllow.c_str());

        TF_CHECK_EQ(p2pcng::AppendAllowList(sAllow.c_str(), "Suite.Peer", pubOrig),
                    p2pcng::IdOk);

        unsigned char pubFound[p2pcng::kEcdsaPubLen] = { 0 };
        TF_CHECK_EQ(p2pcng::FindAllowed(sAllow.c_str(), "Suite.Peer", pubFound),
                    p2pcng::IdOk);
        // memcmp, not p2pcng::ConstTimeEqual: a public key is public, and the
        // comparison primitive stays inside the DLL where the secrets are.
        TF_CHECK(memcmp(pubFound, pubOrig, p2pcng::kEcdsaPubLen) == 0);
        TF_CHECK_EQ(p2pcng::FindAllowed(sAllow.c_str(), "Suite.Stranger", pubFound),
                    p2pcng::IdErrNotFound);

        DeleteFileA(sAllow.c_str());
    }

    DeleteFileA(sId.c_str());
}

// ---------------------------------------------------------------------------
// Login authentication (p2pauth). AuthSelfTest() carries the protocol battery -
// transcript, both blocks, and every refusal path. What is added here is the
// part the self-test cannot reach: the HUB surface, and specifically that a hub
// nobody configured behaves exactly as it did before this feature existed.
// The end-to-end proof (an impostor refused over a real socket) is p2p_authpsk.
// ---------------------------------------------------------------------------
static void Test_LoginAuth()
{
    TF_CASE("the login authenticator passes its own battery")
    {
        TF_CHECK(p2pauth::AuthSelfTest());
    }

    TF_CASE("an unconfigured hub REQUIRES auth, signs nothing, and will not arm")
    {
        // The posture, asserted rather than assumed - and it INVERTED on
        // 2026-08-18 (ProductionPlan.md Stage 3 step 8). This case used to
        // read "an unconfigured hub requires nothing", which was the opt-in
        // guarantee that kept every existing deployment behaving as it did.
        // That guarantee is what the step deliberately withdrew: off-by-saying-
        // nothing meant the deployments that most needed verification were the
        // ones that never asked for it.
        //
        // Requiring it and being unable to enforce it is not a protection, so
        // the third check is the one that matters: such a hub does not start.
        // Full coverage of all five arming outcomes is p2p_armgate.
        P2PeerHub oHub(L"AuthSuite.Bare");
        TF_CHECK(oHub.IsAuthRequired());
        TF_CHECK(!oHub.CanAuthSign());
        TF_CHECK_EQ(oHub.AuthArm(), p2pauth::ArmNoIdentity);
        TF_CHECK(!oHub.CreateHub(L"AuthSuite.Bare"));
    }

    TF_CASE("the flat C surface can provision a hub and read back why it will not arm")
    {
        // ProductionPlan.md Stage 3 step 8 added these entry points, and the
        // reason they had to be added is the point of the case: RequireAuth
        // defaults to ON, and Targetcore_c.h is the ONLY surface a
        // redistributed build offers. Without them the default flip would
        // have been a hard break with no migration reachable from C at all -
        // no way to provision, and no way to opt out.
        P2PeerHubHandle hHub = p2peerhub_create(L"AuthSuite.FlatC");
        TF_CHECK(hHub != nullptr);

        TF_CHECK_EQ(p2peerhub_is_auth_required(hHub), 1);
        TF_CHECK_EQ(p2peerhub_auth_arm(hHub), (int)p2pauth::ArmNoIdentity);
        TF_CHECK(p2peerhub_auth_arm_text(p2peerhub_auth_arm(hHub)) != nullptr);
        TF_CHECK(p2peerhub_auth_allow_list_path(hHub) == nullptr);

        const std::string sKey = IdTempPath("flatckey");
        DeleteFileA(sKey.c_str());
        DeleteFileA((sKey + ".pub").c_str());

        char szFp[p2pcng::kIdFingerprintLen] = { 0 };
        int  nCreated = 0;
        TF_CHECK_EQ(p2peerhub_provision_auth(hHub, sKey.c_str(), szFp,
                                             (unsigned long)sizeof(szFp), &nCreated),
                    (int)p2pcng::IdOk);
        TF_CHECK_EQ(nCreated, 1);
        TF_CHECK(szFp[0] != 0);

        // The identity is half of it. The allow-list is the operator's half,
        // and the arm result now says so rather than repeating itself.
        TF_CHECK_EQ(p2peerhub_auth_arm(hHub), (int)p2pauth::ArmNoAllowList);

        // The migration, over the same surface.
        p2peerhub_require_auth(hHub, 0);
        TF_CHECK_EQ(p2peerhub_is_auth_required(hHub), 0);
        TF_CHECK_EQ(p2peerhub_auth_arm(hHub), (int)p2pauth::ArmNotRequired);

        p2peerhub_destroy(hHub);
        DeleteFileA(sKey.c_str());
        DeleteFileA((sKey + ".pub").c_str());
    }

    TF_CASE("a missing identity file is a named startup failure, not a silent one")
    {
        P2PeerHub oHub(L"AuthSuite.Missing");
        const std::string sNone = IdTempPath("authnone");
        DeleteFileA(sNone.c_str());

        TF_CHECK_EQ(oHub.SetIdentity(sNone.c_str()), p2pcng::IdErrNotFound);
        // ...and the hub is left unable to sign rather than half-configured.
        TF_CHECK(!oHub.CanAuthSign());
    }

    TF_CASE("a configured hub can sign, and enforcement is a separate switch")
    {
        P2PeerHub oHub(L"AuthSuite.Keyed");
        const std::string sKey = IdTempPath("authkey");
        DeleteFileA(sKey.c_str());

        // bCreateIfAbsent: first run generates and protects the key.
        TF_CHECK_EQ(oHub.SetIdentity(sKey.c_str(), true), p2pcng::IdOk);
        TF_CHECK(oHub.CanAuthSign());

        // Holding a key is not the same as demanding one from the peer, and
        // the two are deliberately not coupled. What changed on 2026-08-18 is
        // only which way the switch starts: demanding is now the default, so
        // the round trip is asserted from ON rather than from OFF.
        TF_CHECK(oHub.IsAuthRequired());
        oHub.RequireAuth(false);
        TF_CHECK(!oHub.IsAuthRequired());
        oHub.RequireAuth(true);
        TF_CHECK(oHub.IsAuthRequired());

        // A key alone still does not arm the hub: the allow-list is the half
        // that says WHO, and no library can supply it.
        TF_CHECK_EQ(oHub.AuthArm(), p2pauth::ArmNoAllowList);

        DeleteFileA(sKey.c_str());
    }

    TF_CASE("a malformed allow-list is refused whole, not loaded in part")
    {
        P2PeerHub oHub(L"AuthSuite.Allow");
        const std::string sAllow = IdTempPath("authallow");
        DeleteFileA(sAllow.c_str());

        p2pcng::EcdsaP256 oPeer;
        unsigned char pub[p2pcng::kEcdsaPubLen] = { 0 };
        TF_CHECK(oPeer.Generate());
        TF_CHECK(oPeer.ExportPublic(pub));
        TF_CHECK_EQ(p2pcng::AppendAllowList(sAllow.c_str(), "AuthSuite.Peer", pub),
                    p2pcng::IdOk);
        TF_CHECK_EQ(oHub.SetAllowList(sAllow.c_str()), p2pcng::IdOk);

        // Append a line that is not an entry. A partially loaded allow-list is
        // the dangerous outcome - it silently drops peers - so the load fails
        // as a whole and the hub keeps the list it already validated.
        HANDLE h = CreateFileA(sAllow.c_str(), FILE_APPEND_DATA, 0, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        TF_CHECK(h != INVALID_HANDLE_VALUE);
        if (h != INVALID_HANDLE_VALUE)
        {
            const char szJunk[] = "AuthSuite.Broken notahexkey\r\n";
            DWORD cbWritten = 0;
            WriteFile(h, szJunk, (DWORD)(sizeof(szJunk) - 1), &cbWritten, nullptr);
            CloseHandle(h);
            TF_CHECK_EQ(oHub.ReloadAllowList(), p2pcng::IdErrFormat);
        }

        DeleteFileA(sAllow.c_str());
    }
}

// ---------------------------------------------------------------------------
// Payload cypher (P2PeerioGcm) and the frame seam it plugs into.
//
// GcmCryptoSelfTest() carries the cipher battery - round trip, nonce freshness,
// bit-flip detection in all three regions of the sealed frame, truncation, and
// the wrong key. What is added here is the part the self-test cannot reach: the
// P2Piomage geometry, i.e. that a frame which GREW by 28 bytes still describes
// itself correctly in a header that is not itself encrypted.
//
// The forgery path is deliberately not driven here. DecryptP2PiomageSwap()
// answers a tag failure by posting P2Pmsg_CypherEx, which dereferences m_pCon -
// null on a P2Peerio that was never registered against a connection. Detection
// itself is covered at the cipher level in GcmCryptoSelfTest; the end-to-end
// proof that a forged frame drops the connection belongs to p2p_authrelay.
// ---------------------------------------------------------------------------
static void Test_PayloadCypher()
{
    TF_CASE("the payload cypher passes its own battery")
    {
        TF_CHECK(GcmCryptoSelfTest());
    }

    TF_CASE("an unconfigured P2Peerio is still a plaintext passthrough")
    {
        // The opt-in guarantee at the crypto seam, matching the one asserted
        // for the hub above: no cypher posted means the frame is handed back
        // by identity, pointer and all.
        P2Peerio oIo;
        const char szBody[] = "unsealed";
        P2Piomage *pPlain = P2Piomage_Alloc(szBody, (UINT32)sizeof(szBody));

        TF_CHECK(oIo.EncryptP2PiomageSwap(pPlain) == pPlain);
        TF_CHECK(oIo.DecryptP2PiomageSwap(pPlain) == pPlain);

        P2Piomage_Release(pPlain);
    }

    TF_CASE("a sealed frame grows by nonce+tag and says so in its header")
    {
        unsigned char aKey[p2pcng::kAesKeyLen];
        for (size_t i = 0; i < sizeof(aKey); ++i)
            aKey[i] = (unsigned char)(i + 3);

        P2PeerioGcm *pGcm = new P2PeerioGcm();
        pGcm->SetKey((const char *)aKey, (int)sizeof(aKey), 0, 0);

        P2Peerio oIo;
        oIo.PostP2Pcrypto(pGcm);      // takes ownership

        const char szBody[] = "sealed payload, header in clear";
        P2Piomage *pPlain = P2Piomage_Alloc(szBody, (UINT32)sizeof(szBody));
        const UINT nPlainBody  = IOmage_Sizeof(pPlain);
        const UINT nPlainFrame = P2Piomage_Sizeof(pPlain);

        const P2Piomage *pSealed = oIo.EncryptP2PiomageSwap(pPlain);
        TF_CHECK(pSealed != pPlain);

        // 12-byte nonce + 16-byte tag, on the body and therefore on the frame.
        TF_CHECK(IOmage_Sizeof(pSealed)    == nPlainBody  + 28);
        TF_CHECK(P2Piomage_Sizeof(pSealed) == nPlainFrame + 28);

        // The header is readable without the key - that is what lets a
        // receiver size its buffer before it can authenticate anything.
        TF_CHECK(VBLock_SyncAddr(pSealed->oSync.uiSync1) ==
                 VBLock_SyncAddr(pPlain->oSync.uiSync1));
        TF_CHECK(pSealed->oSync.uiSync2 == ~pSealed->oSync.uiSync1);

        // ...and the body genuinely is not the plaintext.
        TF_CHECK(memcmp(&pSealed->cIOmage, &pPlain->cIOmage, nPlainBody) != 0);

        // Round trip restores the original frame exactly, header included.
        P2Piomage *pOpened = oIo.DecryptP2PiomageSwap(pSealed);
        TF_CHECK(pOpened != 0);
        if (pOpened)
        {
            TF_CHECK(IOmage_Sizeof(pOpened)    == nPlainBody);
            TF_CHECK(P2Piomage_Sizeof(pOpened) == nPlainFrame);
            TF_CHECK(memcmp(&pOpened->cIOmage, &pPlain->cIOmage, nPlainBody) == 0);
            P2Piomage_Release(pOpened);
        }

        P2Piomage_Release(pPlain);
    }
}

// ---------------------------------------------------------------------------
// End-to-end payload seal (p2pseal). Distinct from the connection cypher: that
// one protects a HOP, and an intermediate hub necessarily decrypts it because
// routing is decided on the destination address. This seals the BODY to the
// destination, so every hub on the path can route it and none can read it.
//
// SealSelfTest() carries the battery - round trip, wrong recipient, wrong
// sender, the body moved to another address pair, a bit flipped in each of the
// five regions, truncation, and a verify-only key refusing to sign. What is
// added here is the property an intermediate hub actually depends on, asserted
// against the raw bytes rather than inside the module that produced them.
// ---------------------------------------------------------------------------
static void Test_EndToEndSeal()
{
    TF_CASE("the end-to-end seal passes its own battery")
    {
        TF_CHECK(p2pseal::SealSelfTest());
    }

    TF_CASE("a sealed body carries no trace of the plaintext")
    {
        p2pcng::EcdsaP256 oSender;   // A's identity
        p2pcng::EcdhP256  oRecip;    // C's static agreement key
        TF_CHECK(oSender.Generate());
        TF_CHECK(oRecip.Generate());

        unsigned char aSenderPub[p2pcng::kEcdsaPubLen];
        unsigned char aRecipAgree[p2pcng::kEcdhPubLen];
        TF_CHECK(oSender.ExportPublic(aSenderPub));
        TF_CHECK(oRecip.ExportPublic(aRecipAgree));

        const char szSecret[] = "top-secret-payload";
        const size_t cbPlain  = sizeof(szSecret);
        const size_t cbSealed = p2pseal::SealedSize(cbPlain);

        std::vector<unsigned char> vSealed(cbSealed);
        size_t cbGot = 0;
        TF_CHECK(p2pseal::Seal(oSender, aRecipAgree,
                               L"VNet1:Root", L"VNet1:Root.B.C",
                               szSecret, cbPlain,
                               &vSealed[0], cbSealed, &cbGot) == p2pseal::SealOk);
        TF_CHECK(cbGot == cbSealed);
        // ver 1 + sealed_at 8 + eph 64 + count 1 + slot 68 + nonce 12
        //   + tag 16 + sig 64 = 234, for ONE reader.
        // Was 156 until the v1 format (Stage 3 step 10) put a version byte and
        // a signed timestamp in front, and 165 until v2 (Stage 3 step 20) made
        // the body a multi-recipient envelope: the content key is now random
        // and wrapped once per reader, which is what lets a sender name an
        // intermediate hub that may read. One reader costs one 68-byte slot.
        // The literal is spelled out rather than written as kSealOverhead on
        // purpose: this case exists to NOTICE a size change, and one that
        // tracked the constant would agree with any change automatically -
        // which is exactly what it did not do here, and why this line had to
        // be edited by hand twice now.
        TF_CHECK(cbSealed == cbPlain + 234);

        // This is the assertion the intermediate hub rests on, and the same one
        // the Java EndToEndDirectTest makes about what B observes.
        bool bLeaked = false;
        for (size_t i = 0; i + cbPlain <= cbSealed; ++i)
            if (memcmp(&vSealed[i], szSecret, cbPlain) == 0) { bLeaked = true; break; }
        TF_CHECK(!bLeaked);

        // ...and the destination still recovers it exactly.
        std::vector<unsigned char> vOpened(cbPlain);
        TF_CHECK(p2pseal::Open(oRecip, aSenderPub,
                               L"VNet1:Root", L"VNet1:Root.B.C",
                               &vSealed[0], cbSealed,
                               &vOpened[0], cbPlain, &cbGot) == p2pseal::SealOk);
        TF_CHECK(cbGot == cbPlain);
        TF_CHECK(memcmp(&vOpened[0], szSecret, cbPlain) == 0);
    }

    TF_CASE("an intermediate holding no keys cannot open what it forwards")
    {
        // B is a hub with no end-to-end keys at all - the case the Java test
        // builds explicitly ("intermediate: no keys"). It can route the message
        // because src and dst are in clear, and that is the whole of what it can do.
        p2pcng::EcdsaP256 oSender;
        p2pcng::EcdhP256  oRecip, oIntermediate;
        TF_CHECK(oSender.Generate());
        TF_CHECK(oRecip.Generate());
        TF_CHECK(oIntermediate.Generate());   // B's own key, unrelated to the pair

        unsigned char aSenderPub[p2pcng::kEcdsaPubLen];
        unsigned char aRecipAgree[p2pcng::kEcdhPubLen];
        TF_CHECK(oSender.ExportPublic(aSenderPub));
        TF_CHECK(oRecip.ExportPublic(aRecipAgree));

        const char szSecret[] = "not for the middle";
        const size_t cbPlain  = sizeof(szSecret);
        const size_t cbSealed = p2pseal::SealedSize(cbPlain);

        std::vector<unsigned char> vSealed(cbSealed);
        std::vector<unsigned char> vOpened(cbPlain);
        TF_CHECK(p2pseal::Seal(oSender, aRecipAgree,
                               L"VNet1:Root", L"VNet1:Root.B.C",
                               szSecret, cbPlain,
                               &vSealed[0], cbSealed, 0) == p2pseal::SealOk);

        // B has a perfectly good agreement key. It is simply not the one the
        // body was sealed to, and holding a key is not the same as being the
        // recipient.
        //
        // SealErrNotAReader since v2 (Stage 3 step 20), where this said
        // SealErrTag. Not a weakening - a sharpening. Under v1 the wrong key
        // derived the wrong secret and the GCM tag failed, which is the right
        // outcome reached by the only route available. v2 looks for this
        // reader's slot tag first, finds none, and can therefore say WHICH of
        // the two things went wrong. That distinction is what a relay needs:
        // "this body is not addressed to me" means forward it, "this body is
        // damaged" means drop it, and SealErrTag alone could not tell a hub
        // which one it was holding.
        TF_CHECK(p2pseal::Open(oIntermediate, aSenderPub,
                               L"VNet1:Root", L"VNet1:Root.B.C",
                               &vSealed[0], cbSealed,
                               &vOpened[0], cbPlain, 0) == p2pseal::SealErrNotAReader);
    }
}

// ---------------------------------------------------------------------------
// A BIG undeliverable message must still be reported.
//
// The report embeds the message it reports on, so it is always LARGER than the
// thing that failed - and it is built in a 16-bit addressed message heap, which
// stops at 65535 bytes. Nothing bounded either side of that, and the message was
// embedded TWICE: once as the wrap, and once again inside the diagnostic event
// AFPmsg() deep-copied it into, which ExceptionFactory then attaches.
//
// Measured on Windows, Debug, before the fix (report = IOMAGE, i.e. what a send
// would put on the wire). Off Windows this path failed earlier and differently -
// see the ring-pointer note in WrappedResponseFactory - so these sizes were
// never reachable there:
//
//     payload   message   report        outcome
//       8000      8991     22574        fine
//      29000     29991     64574        fine, and 961 bytes from the ceiling
//      30000     30991        --        THREW "Internal VBHeapRoot.uVBLockAddr=1
//                                       corruption" from VBHeapRoot_SetFree
//                                       (aFree=65561), on the ROUTING HUB'S
//                                       PUMP THREAD, and no report was sent
//
// A stock peer may send 32768 bytes (P2Peerio::m_dwMaxRecvSize), so that band is
// reachable by any logged-in peer and by any application posting a large message
// to an address that has just gone away. The pump caught the throw and the hub
// survived - measured, and it is why this is a lost-report defect rather than a
// denial of service - but the sender was never told, and the P2Pevent built for
// the report leaked on the way out.
//
// The fix is in two places because the two copies are bounded by different
// things: RouteP2PeerMsg no longer copies the message into the event, and
// WrappedResponseFactory elides the embedded body past MAX_P2PmsgWrapEmbed.
//
// WHAT THESE CASES DO NOT COVER, stated so a green run is not over-read. They
// guard the HEAP limit. They do not guard the second one - a report that is
// built but still too big for the receiver to accept (32768) - because they
// build the diagnostic event themselves and so cannot see RouteP2PeerMsg's.
// Measured: with the body elided but AFPmsg() restored, every case here passes
// and p2p_bigreport is the sole red, failing at 38424 bytes with the connection
// dropped. That test is the guard on that half.
static void Test_UndeliverableReportBounded()
{
    // The size that threw. Chosen from the measurement above rather than from
    // the top of the range, so this case sits exactly where the defect started.
    static const int kBigPayload = 30000;

    TF_CASE("a big undeliverable message is still reported")
    {
        static const P2PaddrSTR kHub = L"BigReport.Hub";

        CascadeHub oHub(kHub);
        oHub.RequireAuth ( false );
        HANDLE     hThread = oHub.SpawnHub();
        TF_CHECK(hThread != NULL);

        if (hThread)
        {
            std::vector<char> vPayload((size_t)kBigPayload, 'A');
            PostP2Pmsg(new P2PeerMsg32(L"BigReport.Src", L"BigReport.Dst",
                                       P2Pmsg_BCast, &vPayload[0],
                                       (P2Psize_t)kBigPayload),
                       oHub.GetHubID());
            Sleep(1500);

            // Two laps: the seed, and the report about it. Without the fix the
            // report throws while being built, so the count stops at 1 - the
            // message is never answered at all. (The report is itself
            // undeliverable here, which is what session 31's cap drops; it is
            // counted first, in PeekP2PeerMsg, before that decision.)
            TF_CHECK_EQ(oHub.m_nRouted.load(), 2);
        }

        oHub.CloseHub();
        if (hThread) { WaitForSingleObject(hThread, 3000); CloseHandle(hThread); }
    }

    TF_CASE("the report fits down the wire, and stays a wrapped message")
    {
        std::vector<char> vPayload((size_t)kBigPayload, 'A');
        P2PeerMsg32 oMsg(L"BigReport.Src", L"BigReport.Dst", P2Pmsg_BCast,
                         &vPayload[0], (P2Psize_t)kBigPayload);

        // The event RouteP2PeerMsg builds - deliberately WITHOUT AFPmsg(), so
        // this measures what the live path now produces.
        P2Pevent* pEVT = EVERR->MODULE
                              ->Message_T("Message not deliverable")
                              ->Advice_T("Connection lost")
                              ->HResult(P2Pevent_UNDELIVERABLE)
                              ->Group("P2P");
        P2PeerMsg* pReport = oMsg.ExceptionFactory(pEVT);
        pEVT->Cancel();
        TF_CHECK(pReport != nullptr);

        if (pReport)
        {
            // It must fit inside what a peer will accept, or the frame is
            // refused on arrival and the connection dropped - a second way for
            // the sender not to be told. Measured at 8280 bytes with the body
            // elided; the bound is the transport's own maximum.
            pReport->PrepareP2Piomage(~(DWORD)0);
            const UINT nImage = pReport->P2PiomageSize();
            pReport->ReleaseP2Piomage();
            TF_CHECK(nImage <= (UINT)MAX_P2Psize);

            // Eliding the BODY must not stop it being a wrapped message: the
            // stock On_MsgCatch reaches (*pMsg)[1], and an application may
            // unwrap. Name and addresses survive; the payload does not.
            TF_CHECK(pReport->IsWrapped());
            P2PeerMsg* pBack = pReport->UnwrapFactory();
            TF_CHECK(pBack != nullptr);
            if (pBack)
            {
                TF_CHECK(wcscmp(pBack->GetSource(), L"BigReport.Src") == 0);
                TF_CHECK(wcscmp(pBack->GetDestin(), L"BigReport.Dst") == 0);
                TF_CHECK_EQ((int)pBack->DataSize(), 0);
                delete pBack;
            }
            delete pReport;
        }
    }

    TF_CASE("a small undeliverable message still carries its body back")
    {
        // The elision is a bound, not a policy change: under it, nothing about
        // the report changes. This is the half that would silently disappear if
        // the bound were ever set too low.
        static const int kSmallPayload = 256;
        std::vector<char> vPayload((size_t)kSmallPayload, 'B');
        P2PeerMsg32 oMsg(L"BigReport.Src", L"BigReport.Dst", P2Pmsg_BCast,
                         &vPayload[0], (P2Psize_t)kSmallPayload);

        P2Pevent* pEVT = EVERR->MODULE
                              ->Message_T("Message not deliverable")
                              ->HResult(P2Pevent_UNDELIVERABLE)
                              ->Group("P2P");
        P2PeerMsg* pReport = oMsg.ExceptionFactory(pEVT);
        pEVT->Cancel();

        if (pReport)
        {
            P2PeerMsg* pBack = pReport->UnwrapFactory();
            TF_CHECK(pBack != nullptr);
            if (pBack)
            {
                TF_CHECK_EQ((int)pBack->DataSize(), kSmallPayload);
                const char* pData = pBack->Data();
                TF_CHECK(pData != nullptr);
                if (pData)
                    TF_CHECK(memcmp(pData, &vPayload[0], kSmallPayload) == 0);
                delete pBack;
            }
            delete pReport;
        }
    }

    // Targetcore 3.7.1 (p2p_performance.md M6): the report quotes the message's
    // LIVE bytes. The embedded image is the message's heap, and since Msgcore
    // 3.5.1 a heap doubles when it grows, so untrimmed it carried up to half
    // its size in free space. The embedded image's length is read off the image
    // itself (P2Piomage_Sizeof, its oSync length): NOT through UnwrapFactory,
    // whose copy is built in a heap with room to spare (measured 4,896 bytes
    // for an 843-byte image).
    TF_CASE("a report embeds the message trimmed, not its whole heap")
    {
        auto ArenaOf = [](P2PeerMsg& m) {
            m.PrepareP2Piomage(~(DWORD)0);
            const UINT n = m.P2PiomageSize();
            m.ReleaseP2Piomage();
            return n;
        };
        static const int kPayload = 256;
        std::vector<char> vPayload((size_t)kPayload, 'C');
        P2PeerMsg32 oMsg(L"BigReport.Src", L"BigReport.Dst", P2Pmsg_BCast,
                         &vPayload[0], (P2Psize_t)kPayload);
        const UINT nHeap = ArenaOf(oMsg);

        P2Pevent* pEVT = EVERR->MODULE
                              ->Message_T("Message not deliverable")
                              ->HResult(P2Pevent_UNDELIVERABLE)
                              ->Group("P2P");
        P2PeerMsg* pReport = oMsg.ExceptionFactory(pEVT);
        pEVT->Cancel();
        TF_CHECK(pReport != nullptr);
        if (pReport)
        {
            const UINT nLive = ArenaOf(oMsg);      // the factory trimmed it
            TF_CHECK(nLive < nHeap);
            TF_CHECK(pReport->IsWrapped());
            const P2Piomage* pEmbedded = (const P2Piomage*)
                pReport->r_item(VBLockBSTR_WRP).r_data().c_vBlob();
            const UINT nEmbedded = P2Piomage_Sizeof(pEmbedded);
            TF_CHECK_EQ(nEmbedded, nLive);
            P2PeerMsg* pBack = pReport->UnwrapFactory();
            TF_CHECK(pBack != nullptr);
            if (pBack)
            {
                TF_CHECK_EQ((int)pBack->DataSize(), kPayload);
                printf("    [M6] embedded message: %u -> %u bytes\n", nHeap, nEmbedded);
                delete pBack;
            }
            delete pReport;
        }
    }
}

// ---------------------------------------------------------------------------
// F-P6-5 (c): P2PeerMsgnn's constructor builds the Net item in one pass
// (P2PeerMsg::InitNetAddr) instead of InitItem + SetSource + SetDestin. The
// image must be the one the old route built, byte for byte - so a peer on an
// older build reads it exactly as before. OldRoute below IS the old
// constructor body, kept verbatim as the reference.
static std::vector<char> TcImageBytes(P3PmsgBSTR& oMsg)
{
    oMsg.PrepareP2Piomage(~(DWORD)0);
    const UINT n = oMsg.P2PiomageSize();
    const char* p = (const char*)oMsg.P2Piomage();
    std::vector<char> v(p, p + n);
    oMsg.ReleaseP2Piomage();
    return v;
}

template<UCHAR uBSTRnn>
struct OldRoute : public P2PeerMsgnn<uBSTRnn>
{
    OldRoute(P2PaddrSTR src, P2PaddrSTR dst, P2PmsgID name, const void* pv, P2Psize_t n)
        : P2PeerMsgnn<uBSTRnn>((VBLsize)2024)
    {
        this->r_name().c_name(name);
        this->SetSource(P3PmsgField(TMsg_Src, DataWSTR08(src)));
        this->SetDestin(P3PmsgField(TMsg_Dst, DataWSTR08(dst)));
        if (n <= 255)
            this->InitItem(VBLockBSTR_MSG, P3PmsgData(pv, n, VBLockData_BLOB08));
        else
            this->InitItem(VBLockBSTR_MSG, P3PmsgData(pv, n, VBLockData_BLOB16));
    }
};

template<UCHAR uBSTRnn>
static void NetAddrCompareOne(const wchar_t* src, const wchar_t* dst, const void* pv,
                              P2Psize_t n, int& nCompared, int& nDiffer)
{
    std::vector<char> vNew, vOld;
    try
    {
        P2PeerMsgnn<uBSTRnn> oNew(src, dst, P2Pmsg_BCast, pv, n);
        OldRoute<uBSTRnn>    oOld(src, dst, P2Pmsg_BCast, pv, n);
        vNew = TcImageBytes(oNew);
        vOld = TcImageBytes(oOld);
        // And the fields read back as what was put in
        if (CString(oNew.GetSource()) != src || CString(oNew.GetDestin()) != dst ||
            (P2Psize_t)oNew.DataSize() != n)
        {
            printf("    [F-P6-5] width %u n=%u: fields do not read back\n", (UINT)uBSTRnn, (UINT)n);
            ++nDiffer;
        }
    }
    catch (P2Pevent* pEVT)
    {
        printf("    [F-P6-5] width %u n=%u src=%ls: threw\n", (UINT)uBSTRnn, (UINT)n, src);
        if (pEVT) { if (nDiffer == 0) pEVT->Print(); pEVT->Cancel(false); }
        ++nDiffer;
        return;
    }
    ++nCompared;
    if (vNew != vOld)
    {
        ++nDiffer;
        size_t i = 0;
        while (i < vNew.size() && i < vOld.size() && vNew[i] == vOld[i]) ++i;
        printf("    [F-P6-5] width %u n=%u src=%ls: images differ at byte %zu (%zu vs %zu bytes)\n",
               (UINT)uBSTRnn, (UINT)n, src, i, vNew.size(), vOld.size());
    }
}

static void Test_NetAddrFastPath()
{
    TF_CASE("F-P6-5: P2PeerMsgnn's one-pass Net item builds the image SetSource + SetDestin built, byte for byte")
    {
        static char aBlob[3000];
        for (int i = 0; i < (int)sizeof(aBlob); i++) aBlob[i] = (char)(i * 5 + 3);
        static const std::wstring sLong(100, L'q');   // WSTR08: 255 bytes at most
        const wchar_t* kAddr[][2] = {
            { L"PerfAB.Client", L"PerfAB.Server" },
            { L"A",             L"Root.Hub.Child.Leaf" },
            { L"",              L"Dst" },
            { sLong.c_str(),    L"Root" },
        };
        const P2Psize_t kSizes[] = { 0, 2, 64, 255, 256, 3000 };
        int nCompared = 0, nDiffer = 0;
        for (auto& a : kAddr)
            for (P2Psize_t n : kSizes)
            {
                NetAddrCompareOne<VBLock_Addr16>(a[0], a[1], aBlob, n, nCompared, nDiffer);
                NetAddrCompareOne<VBLock_Addr32>(a[0], a[1], aBlob, n, nCompared, nDiffer);
                NetAddrCompareOne<VBLock_Addr64>(a[0], a[1], aBlob, n, nCompared, nDiffer);
            }
        printf("    [F-P6-5] %d images compared, %d differ\n", nCompared, nDiffer);
        TF_CHECK_EQ(nCompared, 72);
        TF_CHECK_EQ(nDiffer, 0);
    }
}

// ---------------------------------------------------------------------------
// PerformP2PeventNotn: a sink callback that closes ITS OWN sink.
// Until Targetcore 3.16.1 the walk read the closed sink's pTarget after the
// callback returned, from freed memory: in Debug the fill read as a target and
// the pump lookup threw ("P2PmsgPumpID=... not started"). The walk now works
// from a copy of the sink. A second sink registered after the first must
// still be notified, exactly once, and the self-closing sink must be gone.
namespace EventNotnSelfClose
{
    static P2PeventSinkID s_nSelf   = 0;
    static int            s_nSelfCalls  = 0;
    static int            s_nOtherCalls = 0;

    static void WINAPI SelfClosing(P2PeventSinkID nSinkID, DWORD_PTR, const P2Pevent&)
    {
        s_nSelfCalls++;
        CloseP2PeventSink(nSinkID);
    }
    static void WINAPI Counting(P2PeventSinkID, DWORD_PTR, const P2Pevent&)
    {
        s_nOtherCalls++;
    }
}

static void Test_EventNotnSelfClose()
{
    TF_CASE("PerformP2PeventNotn: a callback closing its own sink");
    {
        using namespace EventNotnSelfClose;
        s_nSelfCalls = s_nOtherCalls = 0;
        s_nSelf = CreateP2PeventSinkdebug(1, SelfClosing, true);
        const P2PeventSinkID nOther = CreateP2PeventSinkdebug(2, Counting, true);
        TF_CHECK(s_nSelf != 0 && nOther != 0 && s_nSelf != nOther);

        P2Pevent oEvent;
        oEvent.InitEvent(P2Pevent_LOG);
        int nNotn = -1;
        bool bThrew = false;
        try { nNotn = PerformP2PeventNotn(&oEvent); }
        catch (...) { bThrew = true; }
        TF_CHECK(!bThrew);
        TF_CHECK_EQ(s_nSelfCalls, 1);
        TF_CHECK_EQ(s_nOtherCalls, 1);
        TF_CHECK(nNotn >= 2);                       // other sinks may be registered too
        TF_CHECK(!CloseP2PeventSink(s_nSelf));      // already closed by its callback

        // A second walk reaches only the sink still open
        try { PerformP2PeventNotn(&oEvent); }
        catch (...) { bThrew = true; }
        TF_CHECK(!bThrew);
        TF_CHECK_EQ(s_nSelfCalls, 1);
        TF_CHECK_EQ(s_nOtherCalls, 2);
        TF_CHECK(CloseP2PeventSink(nOther));
    }
}

// ---------------------------------------------------------------------------
// The payload a relay attestation covers (P2PeerMsg::GetAttestPayload)
//
// Until 2026-12-13 the attestation signed Data()/DataSize(), which exist only
// for a raw payload: a message with an ID and a P3P body made the ORIGIN
// throw on its send path and drop its link (TargetcoreMFC/UiBinding.md 4.8;
// the network test is p2p_authancestor phase 2b). These cases pin what the
// fix promises: a raw payload is covered exactly as before; a P3P body by an
// encoding that survives copying, differs whenever the body does, refuses
// what it cannot cover, and is the same bytes on every platform (the golden
// vector, which this suite checks on Windows and on Linux).
// ---------------------------------------------------------------------------
static std::vector<unsigned char> AttestBytes ( P2PeerMsg& oMsg, bool *pbOk = nullptr )
{
    std::vector<unsigned char> vCanon;
    const void *pv = nullptr;
    size_t      cb = 0;
    const bool  bOk = oMsg.GetAttestPayload ( vCanon, pv, cb );
    if ( pbOk ) *pbOk = bOk;
    if ( !bOk || !pv )
      return std::vector<unsigned char> ( );
    return std::vector<unsigned char> ( (const unsigned char *)pv, (const unsigned char *)pv + cb );
}

static P2PeerMsg* MakeAttestBody ( INT32 n, bool bWide = false, bool bSwap = false )
{
    P2PeerMsg *pMsg = new P2PeerMsg ( L"Attest.Body" );
    pMsg -> SetSource ( L"Attest.A" );
    pMsg -> SetDestin ( L"Attest.B" );
    P3PmsgItem& oBody = pMsg -> r_datn ( );
    oBody.r_Attr().DeclareItem ( L"ui", P3PmsgData(L"A"), true );
    if ( bSwap )
      oBody.r_Desc() += P3PmsgItem ( L"s", P3PmsgData(L"\U0001F600") );
    if ( bWide )
      oBody.r_Desc() += P3PmsgItem ( L"n", P3PmsgData((INT64)n) );
    else
      oBody.r_Desc() += P3PmsgItem ( L"n", P3PmsgData(n) );
    if ( !bSwap )
      oBody.r_Desc() += P3PmsgItem ( L"s", P3PmsgData(L"\U0001F600") );
    return pMsg;
}

static void Test_AttestPayload()
{
    TF_CASE("relay attestation: a raw payload is covered by exactly Data()/DataSize(), as before")
    {
        static const wchar_t kText[] = L"raw payload";
        P2PeerMsg32 oRaw ( L"Attest.A", L"Attest.B", P2Pmsg_BCast, kText, (P2Psize_t)sizeof(kText) );
        std::vector<unsigned char> vCanon;
        const void *pv = nullptr;
        size_t      cb = 0;
        TF_CHECK(oRaw.GetAttestPayload ( vCanon, pv, cb ));
        TF_CHECK(pv == (const void *)oRaw.Data ( ));
        TF_CHECK_EQ(cb, (size_t)oRaw.DataSize ( ));
        TF_CHECK(vCanon.empty ( ));                  // nothing built: the bytes are the message's
    }

    TF_CASE("relay attestation: a P3P body is covered by a canonical encoding that survives copying")
    {
        std::unique_ptr<P2PeerMsg> spMsg ( MakeAttestBody ( 7 ) );
        bool bOk = false;
        const std::vector<unsigned char> vBody = AttestBytes ( *spMsg, &bOk );
        TF_CHECK(bOk);
        TF_CHECK(vBody.size ( ) > 17);

        // A copy, and a copy into a heap of a different size (the compaction
        // after a seal does that), give the same bytes
        P2PeerMsg oCopy ( *spMsg );
        TF_CHECK(AttestBytes ( oCopy ) == vBody);
        P2PeerMsg oBig ( spMsg->GetP2Pmsgnn ( ), (VBLsize)16384 );   // within a 16-bit heap
        oBig = *spMsg;
        TF_CHECK(AttestBytes ( oBig ) == vBody);

        // Asking leaves the message as it was: no node created, same bytes again
        TF_CHECK(AttestBytes ( *spMsg ) == vBody);
    }

    TF_CASE("relay attestation: the encoding changes whenever the body does")
    {
        std::unique_ptr<P2PeerMsg> spA ( MakeAttestBody ( 7 ) );
        std::unique_ptr<P2PeerMsg> spValue ( MakeAttestBody ( 8 ) );
        std::unique_ptr<P2PeerMsg> spType  ( MakeAttestBody ( 7, true ) );
        std::unique_ptr<P2PeerMsg> spOrder ( MakeAttestBody ( 7, false, true ) );
        const std::vector<unsigned char> vA = AttestBytes ( *spA );
        TF_CHECK(!vA.empty ( ));
        TF_CHECK(AttestBytes ( *spValue ) != vA);    // a value
        TF_CHECK(AttestBytes ( *spType  ) != vA);    // the same value, another type
        TF_CHECK(AttestBytes ( *spOrder ) != vA);    // the same children, reordered
        std::unique_ptr<P2PeerMsg> spAttr ( MakeAttestBody ( 7 ) );
        spAttr -> r_datn().r_Attr().DeclareItem ( L"ui", P3PmsgData(L"B"), true );
        TF_CHECK(AttestBytes ( *spAttr ) != vA);     // an attribute
    }

    TF_CASE("relay attestation: nesting deeper than the limit is refused, not followed")
    {
        std::unique_ptr<P2PeerMsg> spMsg ( new P2PeerMsg ( L"Attest.Deep" ) );
        std::vector<std::unique_ptr<P3PmsgItem>> vLevels;
        P3PmsgItem *pLevel = &spMsg -> r_datn ( );
        for ( int i = 0; i <= P2PeerMsg::kAttestMaxDepth + 2; i++ )
        {
          pLevel -> r_Desc() += P3PmsgItem ( L"d", P3PmsgData((INT32)i) );
          vLevels.emplace_back ( new P3PmsgItem ( pLevel->r_Desc().SelectObject ( L"d" ) ) );
          pLevel = vLevels.back ( ).get ( );
        }
        bool bOk = true;
        TF_CHECK(AttestBytes ( *spMsg, &bOk ).empty ( ));
        TF_CHECK(!bOk);
    }

    TF_CASE("relay attestation: the encoding is the same bytes on every platform (golden vector)")
    {
        std::unique_ptr<P2PeerMsg> spMsg ( MakeAttestBody ( 7 ) );
        const std::vector<unsigned char> vGot = AttestBytes ( *spMsg );
        std::string strHex;
        for ( unsigned char b : vGot ) { char sz[4]; std::snprintf ( sz, sizeof(sz), "%02x", b ); strHex += sz; }
        //  Read field by field (P2PeerMsg.cpp, "The canonical encoding"):
        //    tag "P2PeerMsg.P3P.v1\0"
        //    root  name "Msg" (3 units), type 00 NULL
        //      attributes: 1 -> "ui" (2 units), type 1a WSTR16, 1 unit 'A', no attrs, no children
        //      children:   2 -> "n", type 05 INT32, 7 as 8 bytes LE, none, none
        //                       "s", type 1a WSTR16, 2 units D83D DE00 (U+1F600), none, none
        //  The same on Windows (2-byte wchar_t) and Linux (4-byte), which is
        //  what makes it a golden vector
        static const char kGolden[] =
            "5032506565724d73672e5033502e7631" "00"
            "030000004d0073006700" "00"
            "01" "01000000"
              "0200000075006900" "1a" "010000004100" "00" "00"
            "01" "02000000"
              "010000006e00" "05" "0700000000000000" "00" "00"
              "0100000073001a" "020000003dd800de" "00" "00";
        if ( strHex != kGolden )
          std::printf ( "    got:    %s\n", strHex.c_str ( ) );
        TF_CHECK(strHex == kGolden);
    }
}

// ---------------------------------------------------------------------------
// The end-to-end seal of a P3P body (P2PeerMsg::PackP3PBody / RestoreOpened)
//
// Until 2026-12-13 the seal skipped any message whose DataSize() was 0, which
// is every message with an ID and a P3P body, so those crossed a relay
// UNSEALED (TargetcoreMFC/UiBinding.md 4.8; the wire test is p2p_sealwire
// phase 3). These cases pin the pieces the seal path now uses, with the
// encryption itself left out: what is packed comes back as the same tree, a
// marker and a tag must agree, a damaged image is refused, a raw payload is
// handled exactly as before, and a stripped body is a plain blob to sign.
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// The image constructor's ownership contract (2026-12-13)
//
// P2PeerMsg(VBListIOmage*, len) used to read the prefix with c_vBlob() after
// its base had adopted the image, and threw when the root was not a blob. The
// base's destructor then freed the image, and P2Peerio::RecvP2PeerMsg - told a
// failed create leaves the buffer the caller's - freed it again: a double free
// from one byte of any peer's frame (TargetcoreMFC/UiBinding.md 4.8;
// p2p_fuzzframe case 18 drives the receive path itself). The contract now:
// a throw means the walk refused it and the buffer is the caller's; anything
// else is adopted, and refused by IsPrefixValid() and a delete.
// ---------------------------------------------------------------------------
static VBListIOmage* OwnedImageOf ( P3PmsgBSTR& oMsg )
{
    oMsg.PrepareP2Piomage ( ~(DWORD)0 );
    const P2Piomage *pImage = oMsg.P2Piomage ( );
    const UINT n = pImage ? P2Piomage_Sizeof ( pImage ) : 0;
    VBListIOmage *pDup = n ? Msgiomage_Duplicate ( *pImage, (VBLsize)n ) : nullptr;
    oMsg.ReleaseP2Piomage ( );
    return pDup;
}

static void Test_ImagePrefixContract()
{
    TF_CASE("image constructor: a root that is not a prefix is adopted, not thrown, and refused by IsPrefixValid")
    {
        P3PmsgBSTR oNotAPrefix ( L"NotAPrefix", P3PmsgData((INT32)42) );
        VBListIOmage *pDup = OwnedImageOf ( oNotAPrefix );
        TF_CHECK(pDup != nullptr);
        if ( pDup )
        {
          P2PeerMsg *pMsg = nullptr;
          bool bThrew = false;
          try
          {
            pMsg = new P2PeerMsg ( pDup, (VBLsize)P2Piomage_Sizeof ( pDup ) );
          }
          catch ( P2Pevent *pEVT )
          {
            // The old behaviour.  Freeing pDup here, as RecvP2PeerMsg did, was
            // the second free; so this test does not, and fails instead
            bThrew = true;
            if ( pEVT ) pEVT -> Cancel ( false );
          }
          TF_CHECK(!bThrew);
          if ( pMsg )
          {
            TF_CHECK(!pMsg->IsPrefixValid ( ));
            delete pMsg;                         // frees the adopted image, once
          }
        }
    }

    TF_CASE("image constructor: a real message's image keeps a valid prefix")
    {
        static const char kText[] = "prefix contract";
        P2PeerMsg32 oMsg ( L"Prefix.A", L"Prefix.B", P2Pmsg_BCast, kText, (P2Psize_t)sizeof(kText) );
        VBListIOmage *pDup = OwnedImageOf ( oMsg );
        TF_CHECK(pDup != nullptr);
        if ( pDup )
        {
          std::unique_ptr<P2PeerMsg> spMsg ( new P2PeerMsg ( pDup, (VBLsize)P2Piomage_Sizeof ( pDup ) ) );
          TF_CHECK(spMsg->IsPrefixValid ( ));
          TF_CHECK_EQ(spMsg->DataSize ( ), sizeof(kText));
        }
    }
}

// ---------------------------------------------------------------------------
// Every single-byte flip of a message image: refused or adopted, never a crash
//
// Release only: a Debug build ASSERTs on a corrupt image by design, which this
// harness would count as a failure. Two crashes, both reachable by any peer's
// frame, found 2026-12-13 with exactly this loop on Linux Release
// (TargetcoreMFC/UiBinding.md 4.8):
//   - a double free when the image constructor threw after adopting the image
//     (now: it throws only from the walk, so the buffer is ours to free here);
//   - a read through a corrupted link inside AssertValid, the acceptance walk
//     (now: P3PmsgCurs::Goto checks every block of an image heap first).
// p2p_fuzzframe mutates frames at large; this pins the two shapes exactly.
// ---------------------------------------------------------------------------
#if defined(NDEBUG)
static void FlipEveryByte ( const std::vector<unsigned char>& vImg, size_t nFrom
                          , int& nRefused, int& nAdopted )
{
    for ( size_t i = nFrom; i < vImg.size ( ); i++ )
    {
        std::vector<unsigned char> vBad = vImg;
        vBad[i] ^= 0xFF;
        std::vector<UINT64> vAligned ( vBad.size ( ) / sizeof(UINT64) + 2 );
        std::memcpy ( &vAligned[0], &vBad[0], vBad.size ( ) );
        VBListIOmage *pDup = nullptr;
        try { pDup = Msgiomage_Duplicate ( *(const VBListIOmage *)&vAligned[0], (VBLsize)vBad.size ( ) ); }
        catch ( P2Pevent *pEVT ) { if ( pEVT ) pEVT -> Cancel ( false ); ++nRefused; continue; }
        if ( !pDup ) { ++nRefused; continue; }
        P2PeerMsg *pMsg = nullptr;
        try { pMsg = new P2PeerMsg ( pDup, (VBLsize)P2Piomage_Sizeof ( pDup ) ); }
        catch ( P2Pevent *pEVT )
        {
          if ( pEVT ) pEVT -> Cancel ( false );
          P2Piomage_Release ( pDup );            // the walk refused it: ours
          ++nRefused;
          continue;
        }
        try
        {
          if ( !pMsg->IsPrefixValid ( ) ) { ++nRefused; }
          else
          {
            (void)pMsg->IsSealed ( );              // what every inbound message gets first
            pMsg -> AssertValid ( );                // then the acceptance walk
            ++nAdopted;
          }
        }
        catch ( P2Pevent *pEVT ) { if ( pEVT ) pEVT -> Cancel ( false ); ++nRefused; }
        delete pMsg;
    }
}
#endif

static void Test_ImageFlips()
{
#if defined(NDEBUG)
    TF_CASE("image flips (Release): every single-byte flip of a frame is refused or adopted, never a crash")
    {
        static const char kText[] = "every byte of this frame gets flipped once";
        P2PeerMsg32 oMsg ( L"Flip.A", L"Flip.B", P2Pmsg_BCast, kText, (P2Psize_t)sizeof(kText) );
        oMsg.TrimP2Piomage ( );
        oMsg.PrepareP2Piomage ( ~(DWORD)0 );
        const UINT n = oMsg.P2PiomageSize ( );
        std::vector<unsigned char> vImg ( (const unsigned char *)oMsg.P2Piomage ( )
                                        , (const unsigned char *)oMsg.P2Piomage ( ) + n );
        oMsg.ReleaseP2Piomage ( );
        int nRefused = 0, nAdopted = 0;
        FlipEveryByte ( vImg, 0, nRefused, nAdopted );
        TF_CHECK_EQ((size_t)( nRefused + nAdopted ), vImg.size ( ));
        TF_CHECK(nRefused > 0);                  // the checks did refuse some
    }

    TF_CASE("image flips (Release): every single-byte flip of a sealed P3P body is refused or restored, never a crash")
    {
        std::unique_ptr<P2PeerMsg> spMsg ( MakeAttestBody ( 7 ) );
        std::vector<unsigned char> vPacked;
        TF_CHECK(spMsg->PackP3PBody ( vPacked ));
        int nRefused = 0, nRestored = 0;
        for ( size_t i = 19; i < vPacked.size ( ); i++ )
        {
          std::vector<unsigned char> vBad = vPacked;
          vBad[i] ^= 0xFF;
          std::unique_ptr<P2PeerMsg> spTry ( MakeAttestBody ( 7 ) );
          spTry -> StripP3PBody ( );
          spTry -> SetData ( spTry->c_name ( ), "x", 1 );
          spTry -> SetSealed ( vBad.size ( ), true );
          spTry->RestoreOpened ( &vBad[0], vBad.size ( ) ) ? ++nRestored : ++nRefused;
        }
        TF_CHECK_EQ((size_t)( nRefused + nRestored ), vPacked.size ( ) - 19);
        TF_CHECK(nRefused > 0);
    }
#else
    printf ( "    (image flips: Release only - a Debug build asserts on a corrupt image by design)\n" );
#endif
}

static void Test_SealP3PBody()
{
    TF_CASE("P3P seal: what is packed is restored as the same tree, and the marker clears")
    {
        std::unique_ptr<P2PeerMsg> spMsg ( MakeAttestBody ( 7 ) );
        const std::vector<unsigned char> vBefore = AttestBytes ( *spMsg );
        TF_CHECK(spMsg->HasP3PBody ( ));
        TF_CHECK(spMsg->HasBody ( ));
        TF_CHECK_EQ(spMsg->DataSize ( ), (size_t)0);      // why the old seal skipped it

        std::vector<unsigned char> vPacked;
        TF_CHECK(spMsg->PackP3PBody ( vPacked ));
        TF_CHECK(vPacked.size ( ) > 19);

        // What the seal path does to the message once the block is made
        static const unsigned char kBlock[] = { 0xA5, 0x5A, 0x01, 0x02, 0x03 };
        spMsg -> StripP3PBody ( );
        spMsg -> SetData ( spMsg->c_name ( ), kBlock, (P2Psize_t)sizeof(kBlock) );
        spMsg -> SetSealed ( vPacked.size ( ), true );
        TF_CHECK(!spMsg->HasP3PBody ( ));
        TF_CHECK(spMsg->IsSealed ( ));
        TF_CHECK(spMsg->IsSealedP3P ( ));
        size_t cbHint = 0;
        TF_CHECK(spMsg->IsSealed ( &cbHint ));
        TF_CHECK_EQ(cbHint, vPacked.size ( ));

        // A stripped body is a plain blob to the attestation: exactly Data()
        std::vector<unsigned char> vCanon;
        const void *pv = nullptr; size_t cb = 0;
        TF_CHECK(spMsg->GetAttestPayload ( vCanon, pv, cb ));
        TF_CHECK(pv == (const void *)spMsg->Data ( ));
        TF_CHECK_EQ(cb, sizeof(kBlock));

        // Opened: the tree comes back, byte for byte by the canonical encoding
        TF_CHECK(spMsg->RestoreOpened ( &vPacked[0], vPacked.size ( ) ));
        TF_CHECK(!spMsg->IsSealed ( ));
        TF_CHECK(!spMsg->IsSealedP3P ( ));
        TF_CHECK(spMsg->HasP3PBody ( ));
        TF_CHECK(AttestBytes ( *spMsg ) == vBefore);
    }

    TF_CASE("P3P seal: the sealed message survives the send path (compact copy, then the wire image)")
    {
        std::unique_ptr<P2PeerMsg> spMsg ( MakeAttestBody ( 7 ) );
        const std::vector<unsigned char> vBefore = AttestBytes ( *spMsg );
        std::vector<unsigned char> vPacked;
        TF_CHECK(spMsg->PackP3PBody ( vPacked ));
        static const unsigned char kBlock[] = { 0xA5, 0x5A, 0x01, 0x02, 0x03 };
        spMsg -> StripP3PBody ( );
        spMsg -> SetData ( spMsg->c_name ( ), kBlock, (P2Psize_t)sizeof(kBlock) );
        spMsg -> SetSealed ( vPacked.size ( ), true );

        // What CompactSealed does: a fresh heap, the live items copied in
        P2PeerMsg oCompact ( spMsg->GetP2Pmsgnn ( ), (VBLsize)8192 );
        oCompact = *spMsg;
        TF_CHECK(oCompact.IsSealedP3P ( ));

        // What the wire does: the full image, rebuilt by the receive path's
        // constructor from storage the receiver owns
        oCompact.TrimP2Piomage ( );
        oCompact.PrepareP2Piomage ( ~(DWORD)0 );
        const UINT nImage = oCompact.P2PiomageSize ( );
        std::vector<UINT64> vAligned ( nImage / sizeof(UINT64) + 2 );
        std::memcpy ( &vAligned[0], oCompact.P2Piomage ( ), nImage );
        oCompact.ReleaseP2Piomage ( );
        VBListIOmage *pDup = Msgiomage_Duplicate ( *(const VBListIOmage *)&vAligned[0], (VBLsize)nImage );
        TF_CHECK(pDup != nullptr);
        if ( pDup )
        {
          std::unique_ptr<P2PeerMsg> spRecv ( new P2PeerMsg ( pDup, (VBLsize)P2Piomage_Sizeof ( pDup ) ) );
          TF_CHECK(spRecv->IsSealedP3P ( ));
          TF_CHECK(spRecv->RestoreOpened ( &vPacked[0], vPacked.size ( ) ));
          P3PmsgItem& oBody = spRecv -> r_datn ( );
          TF_CHECK(oBody.IsAttributed ( ));            // the ui attribute came through
          TF_CHECK(oBody.IsDescendant ( ));
          TF_CHECK(AttestBytes ( *spRecv ) == vBefore);
        }
    }

    TF_CASE("P3P seal: a marker and a tag that disagree are refused, both ways")
    {
        std::unique_ptr<P2PeerMsg> spMsg ( MakeAttestBody ( 7 ) );
        std::vector<unsigned char> vPacked;
        TF_CHECK(spMsg->PackP3PBody ( vPacked ));

        // A tagged body under a RAW marker: not turned into an application's bytes
        std::unique_ptr<P2PeerMsg> spRawMark ( MakeAttestBody ( 7 ) );
        spRawMark -> StripP3PBody ( );
        spRawMark -> SetData ( spRawMark->c_name ( ), "x", 1 );
        spRawMark -> SetSealed ( vPacked.size ( ), false );
        TF_CHECK(!spRawMark->IsSealedP3P ( ));
        TF_CHECK(!spRawMark->RestoreOpened ( &vPacked[0], vPacked.size ( ) ));

        // Raw bytes under a P3P marker: not turned into a tree
        static const unsigned char kRaw[] = "just application bytes, no tag at all";
        std::unique_ptr<P2PeerMsg> spP3PMark ( MakeAttestBody ( 7 ) );
        spP3PMark -> StripP3PBody ( );
        spP3PMark -> SetData ( spP3PMark->c_name ( ), "x", 1 );
        spP3PMark -> SetSealed ( sizeof(kRaw), true );
        TF_CHECK(!spP3PMark->RestoreOpened ( kRaw, sizeof(kRaw) ));
    }

    TF_CASE("P3P seal: a damaged image is refused, not adopted")
    {
        std::unique_ptr<P2PeerMsg> spMsg ( MakeAttestBody ( 7 ) );
        std::vector<unsigned char> vPacked;
        TF_CHECK(spMsg->PackP3PBody ( vPacked ));
        spMsg -> StripP3PBody ( );
        spMsg -> SetData ( spMsg->c_name ( ), "x", 1 );
        spMsg -> SetSealed ( vPacked.size ( ), true );

        // NOTES: Truncations and a damaged header only.  What lies inside a
        //        well-formed image is checked by the receive path's own
        //        acceptance walk, the one every frame gets (p2p_fuzzframe
        //        drives that), and in a Debug build some of its checks are
        //        assertions - so random flips here would test the build type
        // Cut short, just past the tag
        std::vector<unsigned char> vShort ( vPacked.begin ( ), vPacked.begin ( ) + 19 + 8 );
        TF_CHECK(!spMsg->RestoreOpened ( &vShort[0], vShort.size ( ) ));
        // Cut short by one byte
        std::vector<unsigned char> vOneShort ( vPacked.begin ( ), vPacked.end ( ) - 1 );
        TF_CHECK(!spMsg->RestoreOpened ( &vOneShort[0], vOneShort.size ( ) ));
        // The image header's size and its check word disagree
        std::vector<unsigned char> vBadHdr = vPacked;
        vBadHdr[19] ^= 0x01;
        TF_CHECK(!spMsg->RestoreOpened ( &vBadHdr[0], vBadHdr.size ( ) ));
        TF_CHECK(spMsg->IsSealed ( ));                  // nothing was adopted
    }

    TF_CASE("P3P seal: a raw payload is sealed and restored exactly as before")
    {
        static const char kText[] = "raw payload bytes";
        P2PeerMsg32 oRaw ( L"Attest.A", L"Attest.B", P2Pmsg_BCast, kText, (P2Psize_t)sizeof(kText) );
        TF_CHECK(!oRaw.HasP3PBody ( ));
        TF_CHECK(oRaw.HasBody ( ));
        std::vector<unsigned char> vPacked;
        TF_CHECK(!oRaw.PackP3PBody ( vPacked ));             // nothing to pack: raw path
        oRaw.SetData ( oRaw.c_name ( ), "sealed", 6 );
        oRaw.SetSealed ( sizeof(kText) );
        TF_CHECK(oRaw.IsSealed ( ));
        TF_CHECK(!oRaw.IsSealedP3P ( ));                     // four-byte marker, as before
        TF_CHECK(oRaw.RestoreOpened ( (const unsigned char *)kText, sizeof(kText) ));
        TF_CHECK(!oRaw.IsSealed ( ));
        TF_CHECK_EQ(oRaw.DataSize ( ), sizeof(kText));
        TF_CHECK(std::memcmp ( oRaw.Data ( ), kText, sizeof(kText) ) == 0);
    }
}

// ---------------------------------------------------------------------------
// A message's body through the flat C API (Targetcore 3.18.0, Msgcore 4.2.0;
// the MsgcoreUiLayouts platform floor, gap G4): built with p2peermsg_body and
// the msgcore_* functions, sent through a hub, read in a message sink -- all
// through the C surfaces, as a binding in another language would.
// ---------------------------------------------------------------------------
namespace {

struct MsgSinkCapture
{
    HANDLE  hEvent = nullptr;
    LONG    nCalls = 0;
    wstring wsId, wsName, wsTexts;
    int     nChildren = -1;
    bool    bLentReadable = false, bDestroyRefused = false, bPostRefused = false;
    P2PeerMsgHandle hSeen = nullptr;
    P2PeerHubHandle hHub  = nullptr;
};

// Runs on the hub pump. Reads the body, then tries to free and to repost the
// message it was lent, which must both be refused
static int MsgSinkProbe(void* pvCtx, P2PeerMsgHandle hMsg)
{
    MsgSinkCapture* pCap = (MsgSinkCapture*)pvCtx;
    pCap->hSeen = hMsg;
    const wchar_t* pszId = p2peermsg_c_name(hMsg);
    pCap->wsId = pszId ? pszId : L"";
    MsgFieldHandle hBody = p2peermsg_body(hMsg);
    if (hBody)
    {
        MsgAttrHandle  hAttr = msgcore_attr_from_field(hBody, 0);
        MsgFieldHandle hName = hAttr ? msgcore_attr_select_item(hAttr, L"name") : nullptr;
        if (hName) pCap->wsName = msgcore_field_get_wstr(hName);
        msgcore_field_destroy(hName);
        msgcore_attr_destroy(hAttr);
        pCap->nChildren = msgcore_field_child_count(hBody);
        for (int i = 0; i < pCap->nChildren; i++)
        {
            MsgFieldHandle h = msgcore_field_child_at(hBody, i);
            if (h && msgcore_field_get_data_type(h) == MSGCORE_DATA_WSTR16)
                pCap->wsTexts += wstring(msgcore_field_get_name(h)) + L"=" + msgcore_field_get_wstr(h) + L";";
            msgcore_field_destroy(h);
        }
        msgcore_field_destroy(hBody);
    }
    p2peermsg_destroy(hMsg);                                      // refused: the pump's
    pCap->bDestroyRefused = p2peermsg_c_name(hMsg) != nullptr;
    pCap->bPostRefused    = p2peerhub_post_msg(pCap->hHub, hMsg) == hMsg;
    pCap->bLentReadable   = p2peermsg_body(hMsg) != nullptr;
    InterlockedIncrement(&pCap->nCalls);
    if (pCap->hEvent) SetEvent(pCap->hEvent);
    return 1;
}

} // namespace

static void Test_CApiMsgBody()
{
    TF_CASE("p2peermsg_body: a body built through the C API, seen by C++")
    {
        P2PeerMsgHandle hMsg = p2peermsg_create_msgid(L"Ui.Set");
        TF_CHECK(hMsg != nullptr);
        MsgFieldHandle hBody = p2peermsg_body(hMsg);
        TF_CHECK(hBody != nullptr);
        MsgAttrHandle hAttr = msgcore_attr_from_field(hBody, 1);
        msgcore_field_destroy(msgcore_attr_declare_wstr(hAttr, L"name", L"Combo", 1));
        msgcore_attr_destroy(hAttr);
        msgcore_field_destroy(hBody);
        // Two children of one name, each through a fresh handle (Msgcore rule 2)
        for (const wchar_t* psz : { L"first", L"second" })
        {
            hBody = p2peermsg_body(hMsg);
            msgcore_field_destroy(msgcore_field_append_wstr(hBody, L"Text", psz));
            msgcore_field_destroy(hBody);
        }
        P2PeerMsg& oMsg = *(P2PeerMsg*)hMsg;
        TF_CHECK_EQ((int)oMsg.r_datn().r_Desc().GetCount(), 2);
        TF_CHECK(oMsg.HasP3PBody());
        P3PmsgCurs oCurs ( oMsg.r_datn().r_Desc() );
        TF_CHECK(oCurs.Goto(1) && wcscmp(oCurs.r_item().r_data().c_wstr(), L"second") == 0);
        TF_CHECK(p2peermsg_body(nullptr) == nullptr);
        TF_CHECK(p2peermsg_body((P2PeerMsgHandle)&oCurs) == nullptr);
        p2peermsg_destroy(hMsg);
    }

    TF_CASE("p2peerhub_set_msg_sink: a body sent through a hub and read in C; the lent message is guarded")
    {
        MsgSinkCapture oCap;
        oCap.hEvent = CreateEvent(NULL, FALSE, FALSE, NULL);
        P2PeerHubHandle hHub = p2peerhub_create(L"UnitMesh.BodyHub");
        TF_CHECK(hHub != nullptr);
        oCap.hHub = hHub;
        TF_CHECK_EQ(p2peerhub_set_msg_sink(hHub, MsgSinkProbe, &oCap), 1);
        TF_CHECK_EQ(p2peerhub_set_msg_sink(nullptr, MsgSinkProbe, &oCap), 0);
        p2peerhub_require_auth(hHub, 0);          // refer Test_CApiHubSink (step 8)
        void* pvThread = p2peerhub_spawn_hub(hHub);
        TF_CHECK(pvThread != nullptr);
        if (pvThread)
        {
            P2PeerMsgHandle hMsg = p2peermsg_create_msgid(L"Ui.Set");
            p2peermsg_set_source(hMsg, L"UnitMesh.Sender");
            p2peermsg_set_destin(hMsg, L"UnitMesh.BodyHub");
            MsgFieldHandle hBody = p2peermsg_body(hMsg);
            MsgAttrHandle  hAttr = msgcore_attr_from_field(hBody, 1);
            msgcore_field_destroy(msgcore_attr_declare_wstr(hAttr, L"name", L"List", 1));
            msgcore_attr_destroy(hAttr);
            msgcore_field_destroy(hBody);
            for (const wchar_t* psz : { L"pear", L"pear", L"PEAR" })
            {
                hBody = p2peermsg_body(hMsg);
                msgcore_field_destroy(msgcore_field_append_wstr(hBody, L"Entry", psz));
                msgcore_field_destroy(hBody);
            }
            TF_CHECK(p2peerhub_post_msg(hHub, hMsg) == nullptr);
            TF_CHECK(WaitForSingleObject(oCap.hEvent, 5000) == WAIT_OBJECT_0);
            TF_CHECK_EQ((int)oCap.nCalls, 1);
            TF_CHECK(oCap.wsId == L"Ui.Set");
            TF_CHECK(oCap.wsName == L"List");
            TF_CHECK_EQ(oCap.nChildren, 3);
            TF_CHECK(oCap.wsTexts == L"Entry=pear;Entry=pear;Entry=PEAR;");
            TF_CHECK(oCap.bDestroyRefused);
            TF_CHECK(oCap.bPostRefused);
            TF_CHECK(oCap.bLentReadable);
        }
        p2peerhub_close_hub(hHub);
        if (pvThread)
        {
            // Lent for the call only. The sink sets its event before it returns, and
            // the loan ends after that, so look once the pump thread has ended.
            const bool bEnded = WaitForSingleObject((HANDLE)pvThread, 5000) == WAIT_OBJECT_0;
            TF_CHECK(bEnded);
            if (bEnded)
            {
                TF_CHECK(p2peermsg_c_name(oCap.hSeen) == nullptr);
                TF_CHECK(p2peermsg_body(oCap.hSeen) == nullptr);
            }
            CloseHandle((HANDLE)pvThread);
        }
        TF_CHECK_EQ(p2peerhub_set_msg_sink(hHub, nullptr, nullptr), 1);
        p2peerhub_destroy(hHub);
        CloseHandle(oCap.hEvent);
    }
}

void RunTargetcoreSuite()
{
    Test_NetAddrFastPath();
    Test_MessageValuePlumbing();
    Test_AppFields();
    Test_AddrNameAccessors();
    Test_AddrVNet();
    Test_InMemoryTwoHubDelivery();
    Test_UndeliverableCascade();
    Test_UndeliverableReportBounded();
#ifdef _WIN32
    Test_SwapToDeadWindow();
#endif
    Test_AttestPayload();                // every platform: the golden vector is the point
    Test_SealP3PBody();
    Test_ImagePrefixContract();
    Test_ImageFlips();
    // Restored 2026-08-14 with the ABI they cover. The note that stood here
    // said these were "preserved in MSCS_JavaBindings\Targetcore\" -- only the
    // wrapper SOURCES were ever copied there, never these cases, and that copy
    // has since been deleted too (it had fallen several fixes behind). They are
    // still the only cases in the tree that drive the flat C surface.
    Test_CApiHubSink();
    Test_CApiMsgBody();
    Test_CApiHandleGuards();
    Test_CApiPipeGuards();
    Test_CryptoSelfTest();
    Test_IdentityStore();
    Test_LoginAuth();
    Test_PayloadCypher();
    Test_EndToEndSeal();
    Test_EventNotnSelfClose();
}
