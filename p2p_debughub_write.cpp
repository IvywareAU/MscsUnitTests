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
// p2p_debughub_write.cpp - debug-hub-v2 (D3: change and replay), in one
// process. Built only with P2P_DEBUG_HUB (TargetcoreTools/docs/debug-hub-v2.md).
//
//   1. Same set-up as p2p_debughub_hold, with P2P_DEBUG_HUB_WRITE=1.
//   2. hello's cap has image, edit and inject.
//   3. Edit: a ping held on a breakpoint is edited (int32 and wstr); the
//      reply and DbgHeld show the edited fields, and the handler, once the
//      ping is released, sees the edited values.
//   4. Edit refusals: no such field, a value that does not parse, an int32
//      out of range, a hold that is not held; a request with one bad record
//      changes nothing (all or none).
//   5. Inject: text and hex payloads reach the node hub, from the debug hub's
//      address unless a src is given.
//   6. DbgWatch 2: traffic records carry the image; injecting that image
//      delivers the same message again. A topic override on an image is
//      refused.
//   7. Inject refusals: unknown kind, no dst, an image that fails the frame
//      checks.
//   8. Without P2P_DEBUG_HUB_WRITE (after a restart of the library): cap has
//      image but neither edit nor inject, and both requests are unknown.
//
// Exit code: 0 pass, 1 fail, 2 setup, 3 inconclusive.
//
#include "stdafx.h"
#include "p2p_debughub_common.h"

#include <atomic>
#include <functional>

using namespace dbgtest;

static const P2PaddrSTR kNodeAddr = L"DbgTest.Node";
static const P2PmsgID   kPing     = L"DbgTestPing";
static const P2PmsgID   kText     = L"DbgTestText";

static int g_nFail = 0;
static void Check ( bool b, const char *pszWhat )
{
    std::printf ( "[debughub_write] %s: %s\n", b ? "ok  " : "FAIL", pszWhat );
    std::fflush ( stdout );
    if ( !b ) ++g_nFail;
}

class NodeHub : public P2PeerHub
{
public:
    NodeHub ( ) : P2PeerHub ( kNodeAddr ) {}
    virtual ~NodeHub ( ) { CloseHub ( ); }
    std::atomic<int> m_nPings { 0 };
    std::atomic<int> m_nTexts { 0 };
    std::mutex       m_mx;
    int              m_nLastI = -1;
    std::wstring     m_sLastS, m_sLastText, m_sLastSrc;

    int  LastI ( )             { std::lock_guard<std::mutex> l ( m_mx ); return m_nLastI; }
    std::wstring LastS ( )     { std::lock_guard<std::mutex> l ( m_mx ); return m_sLastS; }
    std::wstring LastText ( )  { std::lock_guard<std::mutex> l ( m_mx ); return m_sLastText; }
    std::wstring LastSrc ( )   { std::lock_guard<std::mutex> l ( m_mx ); return m_sLastSrc; }
protected:
    virtual msgRESULT On_P2PeerMsg ( P2PaddrSTR strP2Paddr, UINT nCode, P2Pmsg_t nMsg
                                   , P2PeerMsg *pMsg, void *pvExtra
                                   , P2P_MSGHANDLERINFO *pHandlerInfo ) override
    {
        const wchar_t *pName = pMsg ? pMsg->c_name ( ) : nullptr;
        if ( pName && wcscmp ( pName, kPing ) == 0 )
        {
            P3PmsgCurs oCurs ( pMsg->r_datn ( ) );
            INT64 k = -1;
            bool  bUnsigned = false;
            std::wstring s;
            if ( oCurs.Goto ( 0 ) )
                oCurs.r_data ( ).ReadAnyInt ( k, bUnsigned );
            if ( oCurs.Goto ( 1 ) && oCurs.r_data ( ).c_wstr ( ) )
                s = oCurs.r_data ( ).c_wstr ( );
            {
                std::lock_guard<std::mutex> l ( m_mx );
                m_nLastI = (int)k;
                m_sLastS = s;
            }
            m_nPings.fetch_add ( 1 );
            return msgHANDLED;
        }
        if ( pName && wcscmp ( pName, kText ) == 0 )
        {
            std::wstring s;
            const size_t n = pMsg->DataSize ( );
            if ( n >= sizeof ( wchar_t ) && pMsg->Data ( ) )
            {
                std::vector<wchar_t> w ( n / sizeof ( wchar_t ) + 1, 0 );
                std::memcpy ( w.data ( ), pMsg->Data ( ), n );
                s = w.data ( );
            }
            {
                std::lock_guard<std::mutex> l ( m_mx );
                m_sLastText = s;
                m_sLastSrc  = pMsg->GetSource ( ) ? pMsg->GetSource ( ) : L"";
            }
            m_nTexts.fetch_add ( 1 );
            return msgHANDLED;
        }
        return P2PeerHub::On_P2PeerMsg ( strP2Paddr, nCode, nMsg, pMsg, pvExtra, pHandlerInfo );
    }
};

//  A hub that relies on the map, as applications do: P2PeerHub's own map
//  sends P2PmsgBCast to On_P2PeerBCast
class MapHub : public P2PeerHub
{
public:
    MapHub ( ) : P2PeerHub ( L"DbgTest.Map" ) {}
    virtual ~MapHub ( ) { CloseHub ( ); }
    std::atomic<int> m_nBCasts { 0 };
protected:
    virtual msgRESULT On_P2PeerBCast ( P2PeerMsg *pMsg ) override
    {
        (void)pMsg;
        m_nBCasts.fetch_add ( 1 );
        return msgHANDLED;
    }
};

static P2PeerMsg* MakePing ( int k )
{
    P2PeerMsg *p = new P2PeerMsg ( kPing );
    p->SetSource ( kNodeAddr );
    p->SetDestin ( kNodeAddr );
    const std::wstring s = L"v" + std::to_wstring ( k );
    P3PmsgItem oI ( P3PmsgField ( L"i", P3PmsgData ( (INT32)k ) ) );
    P3PmsgItem oS ( P3PmsgField ( L"s", P3PmsgData ( s.c_str ( ) ) ) );
    p->r_datn ( ) += oI;
    p->r_datn ( ) += oS;
    return p;
}

static bool WaitFor ( std::function<bool()> f, DWORD ms )
{
    const ULONGLONG t0 = GetTickCount64 ( );
    while ( !f ( ) )
    {
        if ( GetTickCount64 ( ) - t0 > ms ) return false;
        Sleep ( 20 );
    }
    return true;
}

static bool Has ( const std::vector<Record>& v, std::initializer_list<std::string> prefix )
{
    for ( const Record& r : v )
    {
        size_t i = 0;
        bool b = r.size ( ) >= prefix.size ( );
        for ( const std::string& p : prefix )
        {
            if ( !b ) break;
            b = r[i++] == p;
        }
        if ( b ) return true;
    }
    return false;
}

static bool HasWord ( const std::vector<Record>& v, const std::string& w )
{
    for ( const Record& r : v )
        for ( const std::string& f : r )
            if ( f == w ) return true;
    return false;
}

static std::string Join ( const std::vector<Record>& v )
{
    std::string s;
    for ( const Record& r : v )
    {
        for ( const std::string& f : r ) s += f + " | ";
        s += "\n             ";
    }
    return s;
}

static Record OneStop ( Adapter& a, DWORD ms = 5000 )
{
    std::vector<Record> v;
    if ( !a.WaitStops ( v, ms ) )
        return Record ( );
    std::printf ( "           stop: %s\n", Join ( v ).c_str ( ) );
    return v.size ( ) == 1 ? v[0] : Record ( );
}

static std::string Utf16Hex ( const std::wstring& s )
{
    static const char k[] = "0123456789abcdef";
    std::string o;
    const unsigned char *p = (const unsigned char*)s.c_str ( );
    for ( size_t i = 0; i < ( s.size ( ) + 1 ) * sizeof ( wchar_t ); ++i )
    {
        o += k[p[i] >> 4];
        o += k[p[i] & 15];
    }
    return o;
}

static bool StartAdapter ( Adapter& a, HANDLE& h, const std::string& sKey, const std::string& sAcl
                         , const std::wstring& sDebugAddr, short nPort )
{
    if ( a.SetIdentity ( sKey.c_str ( ) ) != p2pcng::IdOk || a.SetAllowList ( sAcl.c_str ( ) ) != p2pcng::IdOk )
        return false;
    a.RequireAuth ( true );
    a.RequireRevocation ( false );
    a.RequireSeal ( false );
    h = a.SpawnHub ( );
    P2PeerConWsa *pCon = P2PeerConWsa::ClientFactory ( sDebugAddr.c_str ( ), L"127.0.0.1", nPort );
    if ( !h || !pCon )
        return false;
    a.PostP2PeerCon ( pCon );
    return a.WaitLogin ( 15000 );
}

static void StopAdapter ( Adapter& a, HANDLE& h )
{
    a.CloseHub ( );
    if ( h )
    {
        WaitForSingleObject ( h, 5000 );
        CloseHandle ( h );
        h = nullptr;
    }
}

static void Run ( Adapter& a, const std::wstring& sDebugAddr, NodeHub& oNode, MapHub& oMap )
{
    std::vector<Record> v;
    const std::string sDbg = N ( sDebugAddr.c_str ( ) );

    // 2. cap
    bool b = a.Request ( sDebugAddr, L"DbgHello", "", v );
    Check ( b && HasWord ( v, "image" ) && HasWord ( v, "edit" ) && HasWord ( v, "inject" ),
            "cap has image, edit and inject" );

    // 3. Edit
    b = a.Request ( sDebugAddr, L"DbgBreak", "bp\tDbgTestPing\n", v );
    Check ( b && Has ( v, { "armed", "1" } ), "DbgBreak bp DbgTestPing -> armed 1" );
    oNode.PostP2PeerMsg ( MakePing ( 1 ) );
    Record r = OneStop ( a );
    Check ( r.size ( ) >= 10 && r[9] == "i:int32=1;s:wstr=v1", "ping 1 stops with i=1, s=v1" );
    const std::string sHold = r.size ( ) > 1 ? r[1] : "0";
    b = a.Request ( sDebugAddr, L"DbgEdit", "set\t" + sHold + "\ti\t42\nset\t" + sHold + "\ts\tedited\n", v );
    std::printf ( "           reply: %s\n", Join ( v ).c_str ( ) );
    Check ( b && Has ( v, { "edited", sHold, "i:int32=42;s:wstr=edited" } ), "DbgEdit i=42, s=edited -> edited <hold> <new fields>" );
    b = a.Request ( sDebugAddr, L"DbgHeld", "", v );
    Check ( b && [&] { for ( const Record& x : v ) if ( x.size ( ) >= 10 && x[0] == "held" && x[1] == sHold && x[9] == "i:int32=42;s:wstr=edited" ) return true; return false; } ( ),
            "DbgHeld shows the edited fields" );
    Sleep ( 200 );
    Check ( oNode.m_nPings.load ( ) == 0, "the edited ping is still held" );
    b = a.Request ( sDebugAddr, L"DbgResume", "continue\tall\n", v );
    Check ( b && Has ( v, { "resumed", "1" } ), "continue all -> resumed 1" );
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 1; }, 5000 ), "the edited ping is handled" );
    Check ( oNode.LastI ( ) == 42 && oNode.LastS ( ) == L"edited", "the handler saw i=42 and s=edited" );

    // 4. Edit refusals
    oNode.PostP2PeerMsg ( MakePing ( 2 ) );
    r = OneStop ( a );
    const std::string sHold2 = r.size ( ) > 1 ? r[1] : "0";
    b = a.Request ( sDebugAddr, L"DbgEdit", "set\t" + sHold2 + "\tnope\t1\n", v );
    Check ( b && Has ( v, { "error", "nofield" } ), "no such field -> error nofield" );
    b = a.Request ( sDebugAddr, L"DbgEdit", "set\t" + sHold2 + "\ti\tabc\n", v );
    Check ( b && Has ( v, { "error", "badvalue" } ), "i = abc -> error badvalue" );
    b = a.Request ( sDebugAddr, L"DbgEdit", "set\t" + sHold2 + "\ti\t99999999999\n", v );
    Check ( b && Has ( v, { "error", "badvalue" } ), "int32 out of range -> error badvalue" );
    b = a.Request ( sDebugAddr, L"DbgEdit", "set\t999999\ti\t1\n", v );
    Check ( b && Has ( v, { "error", "notheld" } ), "a hold that is not held -> error notheld" );
    b = a.Request ( sDebugAddr, L"DbgEdit", "set\t" + sHold2 + "\ti\t7\nset\t" + sHold2 + "\tnope\t1\n", v );
    Check ( b && Has ( v, { "error", "nofield" } ), "one bad record in two -> error" );
    b = a.Request ( sDebugAddr, L"DbgHeld", "", v );
    Check ( b && [&] { for ( const Record& x : v ) if ( x.size ( ) >= 10 && x[1] == sHold2 && x[9] == "i:int32=2;s:wstr=v2" ) return true; return false; } ( ),
            "all or none: the held ping is unchanged" );
    b = a.Request ( sDebugAddr, L"DbgBreak", "", v );
    b = a.Request ( sDebugAddr, L"DbgResume", "continue\tall\n", v );
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 2; }, 5000 ) && oNode.LastI ( ) == 2 && oNode.LastS ( ) == L"v2",
            "the unedited ping is handled as sent" );
    b = a.Request ( sDebugAddr, L"DbgEdit", "set\t" + sHold2 + "\ti\t3\n", v );
    Check ( b && Has ( v, { "error", "notheld" } ), "after the resume the hold is gone -> error notheld" );

    // 5. Inject text and hex
    b = a.Request ( sDebugAddr, L"DbgInject", "inject\ttext\tDbgTest.Node\t\t\tDbgTestText\thello-inject\n", v );
    Check ( b && Has ( v, { "injected", "1" } ), "inject text -> injected 1" );
    Check ( WaitFor ( [&] { return oNode.m_nTexts.load ( ) == 1; }, 5000 ) && oNode.LastText ( ) == L"hello-inject",
            "the node hub got the injected text (posted to the hub given)" );
    Check ( oNode.LastSrc ( ) == sDebugAddr, "an injected message with no src comes from the debug hub" );
    b = a.Request ( sDebugAddr, L"DbgInject", "inject\thex\tDbgTest.Node\tDbgTest.Other\t\tDbgTestText\t"
                                                + Utf16Hex ( L"hx" ) + "\ninject\ttext\t\t\tDbgTest.Node\tDbgTestText\tsecond\n", v );
    Check ( b && Has ( v, { "injected", "2" } ), "inject hex + text in one request -> injected 2" );
    Check ( WaitFor ( [&] { return oNode.m_nTexts.load ( ) == 3; }, 5000 ) && oNode.LastText ( ) == L"second",
            "both reached the node, in order" );

    // 5b. A hub that dispatches through its map, from a src that is not in the process
    b = a.Request ( sDebugAddr, L"DbgInject", "inject\ttext\tDbgTest.Map\tDbgTest.Peer\t\tP2PmsgBCast\tbcast\n", v );
    Check ( b && Has ( v, { "injected", "1" } ), "inject P2PmsgBCast to a map hub -> injected 1" );
    Check ( WaitFor ( [&] { return oMap.m_nBCasts.load ( ) == 1; }, 5000 ), "the map hub's On_P2PeerBCast ran" );

    // 6. DbgWatch 2 and an image inject
    b = a.Request ( sDebugAddr, L"DbgWatch", "2", v );
    Check ( b && Has ( v, { "watching", "2" } ), "DbgWatch 2 -> watching 2" );
    a.TakeTraffic ( );
    oNode.PostP2PeerMsg ( MakePing ( 3 ) );
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 3; }, 5000 ), "ping 3 is handled" );
    std::string sImage;
    Check ( WaitFor ( [&]
    {
        for ( const Record& x : a.TakeTraffic ( ) )
            if ( x.size ( ) >= 10 && x[0] == "msg" && x[6] == "DbgTestPing" && x[3] != "route" && x[7] == "i:int32=3;s:wstr=v3" )
                sImage = x[9];
        return !sImage.empty ( );
    }, 5000 ), "a DbgWatch 2 msg record carries the image" );
    std::printf ( "           image: %zu hex chars\n", sImage.size ( ) );
    b = a.Request ( sDebugAddr, L"DbgWatch", "0", v );
    b = a.Request ( sDebugAddr, L"DbgInject", "inject\timage\t\t\t\t\t" + sImage + "\n", v );
    Check ( b && Has ( v, { "injected", "1" } ), "inject image -> injected 1" );
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 4; }, 5000 ) && oNode.LastI ( ) == 3 && oNode.LastS ( ) == L"v3",
            "the injected image is ping 3 again" );
    b = a.Request ( sDebugAddr, L"DbgInject", "inject\timage\t\t\t\tOtherTopic\t" + sImage + "\n", v );
    Check ( b && Has ( v, { "error", "badvalue" } ), "a topic override on an image -> error badvalue" );

    // 7. Inject refusals
    b = a.Request ( sDebugAddr, L"DbgInject", "inject\tblob\tDbgTest.Node\t\t\tDbgTestText\tx\n", v );
    Check ( b && Has ( v, { "error", "badvalue" } ), "unknown kind -> error badvalue" );
    b = a.Request ( sDebugAddr, L"DbgInject", "inject\ttext\t\t\t\tDbgTestText\tx\n", v );
    Check ( b && Has ( v, { "error", "badvalue" } ), "text with no hub or dst -> error badvalue" );
    b = a.Request ( sDebugAddr, L"DbgInject", "inject\ttext\tNo.Such.Hub\t\t\tDbgTestText\tx\n", v );
    Check ( b && Has ( v, { "error", "badvalue" } ), "a hub not in the process -> error badvalue" );
    b = a.Request ( sDebugAddr, L"DbgInject", "inject\ttext\t" + sDbg + "\t\t\tDbgTestText\tx\n", v );
    Check ( b && Has ( v, { "error", "badvalue" } ), "the debug hub itself -> error badvalue" );
    b = a.Request ( sDebugAddr, L"DbgInject", "inject\timage\t\t\t\t\t" + std::string ( 64, 'a' ) + "\n", v );
    Check ( b && Has ( v, { "error", "badvalue" } ), "an image that fails the frame checks -> error badvalue" );
    Sleep ( 200 );
    Check ( oNode.m_nPings.load ( ) == 4 && oNode.m_nTexts.load ( ) == 3, "nothing refused was delivered" );
}

int main ( int argc, char *argv[] )
{
    const short nPort = ( argc >= 2 ) ? (short)atoi ( argv[1] ) : 7867;
    std::printf ( "=== p2p_debughub_write - debug-hub-v2 edit, inject, images (port %d) ===\n", (int)nPort );
    std::fflush ( stdout );

    const std::string sSec = MakeSecDir ( "p2p_debughub_write" );
    unsigned char pubDebug[p2pcng::kEcdsaPubLen], pubAdapter[p2pcng::kEcdsaPubLen];
    const std::string sDebugKey   = sSec + "\\debug.key";
    const std::string sAdapterKey = sSec + "\\adapter.key";
    const std::string sAdapterAcl = sSec + "\\adapter.allow";
    const std::wstring sDebugAddr = DefaultDebugAddr ( );
    if ( !MakeIdentity ( sDebugKey, pubDebug ) || !MakeIdentity ( sAdapterKey, pubAdapter ) ||
         p2pcng::AppendAllowList ( ( sSec + "\\allow.txt" ).c_str ( ), "TargetcoreTools.Debugger", pubAdapter ) != p2pcng::IdOk ||
         p2pcng::AppendAllowList ( sAdapterAcl.c_str ( ), N ( sDebugAddr.c_str ( ) ).c_str ( ), pubDebug ) != p2pcng::IdOk )
    {
        std::printf ( "SETUP: key or allow-list provisioning failed\n" );
        RemoveSecDir ( sSec );
        return 2;
    }
    SetEnvironmentVariableW ( L"P2P_DEBUG_HUB_PORT", std::to_wstring ( nPort ).c_str ( ) );
    SetEnvironmentVariableW ( L"P2P_DEBUG_HUB_SEC", std::wstring ( sSec.begin ( ), sSec.end ( ) ).c_str ( ) );
    SetEnvironmentVariableW ( L"P2P_DEBUG_HUB_HOLD", nullptr );
    SetEnvironmentVariableW ( L"P2P_DEBUG_HUB_WRITE", L"1" );

    if ( !StartupP2Pmsg ( 16 ) ) { std::printf ( "SETUP: StartupP2Pmsg failed\n" ); return 2; }
    WSADATA oWsa;
    WSAStartup ( MAKEWORD(2,2), &oWsa );

    int nExit = 2;
    {
        NodeHub oNode;
        oNode.RequireAuth ( false );
        oNode.RequireSeal ( false );
        HANDLE hNode = oNode.SpawnHub ( );
        MapHub oMap;
        oMap.RequireAuth ( false );
        HANDLE hMap = oMap.SpawnHub ( );

        Adapter oAdapter;
        HANDLE  hAdapter = nullptr;
        if ( !hNode ) { std::printf ( "SETUP: node hub did not start\n" ); return 2; }
        if ( !StartAdapter ( oAdapter, hAdapter, sAdapterKey, sAdapterAcl, sDebugAddr, nPort ) )
        {
            std::printf ( "\nRESULT: INCONCLUSIVE - the adapter never logged in to the debug hub\n" );
            nExit = 3;
        }
        else
        {
            Check ( true, "adapter logged in (RequireAuth on both ends)" );
            Run ( oAdapter, sDebugAddr, oNode, oMap );
            std::vector<Record> v;
            oAdapter.Request ( sDebugAddr, L"DbgBye", "", v );
            nExit = g_nFail ? 1 : 0;
            std::printf ( "\nRESULT: %s (%d check(s) failed)\n", nExit ? "FAIL" : "PASS", g_nFail );
        }

        StopAdapter ( oAdapter, hAdapter );
        oNode.CloseHub ( );
        WaitForSingleObject ( hNode, 5000 );
        CloseHandle ( hNode );
        oMap.CloseHub ( );
        if ( hMap ) { WaitForSingleObject ( hMap, 5000 ); CloseHandle ( hMap ); }
    }
    CleanupP2Pmsg ( );

    // 8. Writing off
    if ( nExit != 3 )
    {
        SetEnvironmentVariableW ( L"P2P_DEBUG_HUB_WRITE", nullptr );
        if ( !StartupP2Pmsg ( 16 ) ) { std::printf ( "SETUP: StartupP2Pmsg (write off) failed\n" ); return 2; }
        Adapter oAdapter;
        HANDLE  hAdapter = nullptr;
        const bool bIn = StartAdapter ( oAdapter, hAdapter, sAdapterKey, sAdapterAcl, sDebugAddr, nPort );
        Check ( bIn, "write off: the adapter logs in" );
        if ( bIn )
        {
            std::vector<Record> v;
            bool b = oAdapter.Request ( sDebugAddr, L"DbgHello", "", v );
            Check ( b && HasWord ( v, "image" ) && HasWord ( v, "break" ) && !HasWord ( v, "edit" ) && !HasWord ( v, "inject" ),
                    "write off: cap has image and break, not edit or inject" );
            b = oAdapter.Request ( sDebugAddr, L"DbgEdit", "set\t1\ti\t1\n", v );
            Check ( b && Has ( v, { "error", "unknown" } ), "write off: DbgEdit -> error unknown" );
            b = oAdapter.Request ( sDebugAddr, L"DbgInject", "inject\ttext\tDbgTest.Node\t\t\tDbgTestText\tx\n", v );
            Check ( b && Has ( v, { "error", "unknown" } ), "write off: DbgInject -> error unknown" );
            oAdapter.Request ( sDebugAddr, L"DbgBye", "", v );
        }
        StopAdapter ( oAdapter, hAdapter );
        CleanupP2Pmsg ( );
        nExit = g_nFail ? 1 : 0;
        std::printf ( "\nRESULT (with writing off): %s (%d check(s) failed)\n", nExit ? "FAIL" : "PASS", g_nFail );
    }

    WSACleanup ( );
    RemoveSecDir ( sSec );
    return nExit;
}
