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
// p2p_debughub.cpp - debug-hub-v0, attach / observe / detach, in one process.
// Built only with P2P_DEBUG_HUB (TargetcoreTools/docs/debug-hub-v0.md).
//
//   1. The test sets P2P_DEBUG_HUB_PORT / _SEC before StartupP2Pmsg(), with a
//      debug key it generated and an allow-list naming its adapter key, so the
//      debug hub "<exe>.Debug" comes up inside StartupP2Pmsg().
//   2. A node hub, DbgTest.Node, and an adapter hub, TargetcoreTools.Debugger,
//      which logs in to the debug hub over TCP with RequireAuth on both sides.
//   3. DbgHello (hello kgn-attach 2, cap), DbgTree (the node hub is listed),
//      DbgPumps (a pump record for the node hub's own pump), DbgWatch 1.
//   4. 10,000 Msgcore messages through the node hub, each with i:int32=k and
//      s:wstr=v<k>. Every one appears exactly once as a msg record whose
//      decoded fields match what was sent, or is accounted for by "dropped".
//   5. DbgWatch 0, DbgBye (the link closes), and the node hub still works.
//   6. Reattach straight after a bye (a debugger restart): the new link stays
//      up and sees traffic. See ReattachPhase.
//
// Exit code: 0 pass, 1 fail, 2 setup, 3 inconclusive.
//
#include "stdafx.h"
#include "p2p_debughub_common.h"

#include <atomic>
#include <functional>
#include <map>
#include <set>

using namespace dbgtest;

static const P2PaddrSTR kNodeAddr = L"DbgTest.Node";
static const P2PmsgID   kPing     = L"DbgTestPing";
static const int        kCount    = 10000;

static int g_nFail = 0;
static void Check ( bool b, const char *pszWhat )
{
    std::printf ( "[debughub] %s: %s\n", b ? "ok  " : "FAIL", pszWhat );
    std::fflush ( stdout );
    if ( !b ) ++g_nFail;
}

class NodeHub : public P2PeerHub
{
public:
    NodeHub ( ) : P2PeerHub ( kNodeAddr ) {}
    virtual ~NodeHub ( ) { CloseHub ( ); }
    std::atomic<int> m_nPings { 0 };
protected:
    virtual msgRESULT On_P2PeerMsg ( P2PaddrSTR strP2Paddr, UINT nCode, P2Pmsg_t nMsg
                                   , P2PeerMsg *pMsg, void *pvExtra
                                   , P2P_MSGHANDLERINFO *pHandlerInfo ) override
    {
        if ( pMsg && pMsg->c_name ( ) && wcscmp ( pMsg->c_name ( ), kPing ) == 0 )
        {
            m_nPings.fetch_add ( 1 );
            return msgHANDLED;
        }
        return P2PeerHub::On_P2PeerMsg ( strP2Paddr, nCode, nMsg, pMsg, pvExtra, pHandlerInfo );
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

//  Starts an adapter hub that dials the debug hub. True once it has logged in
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

//  6. A second adapter attaches, says bye and leaves at once; a third attaches
//     inside the 200 ms the debug hub used to wait before closing the second's
//     link by ID. The third must keep its link and see traffic well past that.
static void ReattachPhase ( const std::wstring& sDebugAddr, const std::string& sKey, const std::string& sAcl
                          , short nPort, NodeHub& oNode )
{
    std::vector<Record> v;
    ULONGLONG tBye = 0;
    {
        Adapter a2;
        HANDLE  h2 = nullptr;
        const bool b = StartAdapter ( a2, h2, sKey, sAcl, sDebugAddr, nPort );
        Check ( b, "a second adapter logs in" );
        if ( !b )
        {
            StopAdapter ( a2, h2 );
            return;
        }
        Check ( a2.Request ( sDebugAddr, L"DbgBye", "", v ) && Has ( v, { "bye" } ), "second adapter: DbgBye -> bye" );
        tBye = GetTickCount64 ( );
        StopAdapter ( a2, h2 );                 // the adapter leaves first
    }

    Adapter a3;
    HANDLE  h3 = nullptr;
    const bool bIn = StartAdapter ( a3, h3, sKey, sAcl, sDebugAddr, nPort );
    const ULONGLONG nIn = GetTickCount64 ( ) - tBye;
    std::printf ( "           third adapter logged in %llu ms after the second one's bye\n", nIn );
    Check ( bIn, "a third adapter logs in straight after the second one's bye" );
    Check ( bIn && nIn < 200, "the reattach lands inside the old 200 ms close window (else this phase proves nothing)" );
    if ( bIn )
    {
        Check ( a3.Request ( sDebugAddr, L"DbgWatch", "1", v ) && Has ( v, { "watching", "1" } ),
                "reattached: DbgWatch 1 -> watching 1" );
        // 120 messages over 1.2 s: past the old close and any reconnect delay
        const int kReCount = 120;
        for ( int k = 0; k < kReCount; ++k )
        {
            oNode.PostP2PeerMsg ( MakePing ( 100000 + k ) );
            if ( k % 10 == 9 ) Sleep ( 100 );
        }
        Sleep ( 500 );
        long long nSeen = 0, nDropped = 0;
        for ( const Record& r : a3.TakeTraffic ( ) )
        {
            if ( r.size ( ) >= 2 && r[0] == "dropped" ) nDropped += std::stoll ( r[1] );
            if ( r.size ( ) >= 9 && r[0] == "msg" && r[6] == "DbgTestPing" ) ++nSeen;
        }
        std::printf ( "           reattached adapter saw %lld of %d messages, dropped %lld\n", nSeen, kReCount, nDropped );
        Check ( !a3.WaitClosed ( 0 ), "the reattached adapter's link is still up after 1.7 s" );
        Check ( nSeen > 0 && nSeen + nDropped == kReCount, "the reattached adapter sees every message (or its drop)" );
        Check ( a3.Request ( sDebugAddr, L"DbgPumps", "", v ), "the reattached adapter is still answered" );
        Check ( a3.Request ( sDebugAddr, L"DbgBye", "", v ) && Has ( v, { "bye" } ), "reattached: DbgBye -> bye" );
        Check ( a3.WaitClosed ( 5000 ), "the debug hub closed the reattached link after its bye" );
    }
    StopAdapter ( a3, h3 );
}

int main ( int argc, char *argv[] )
{
    const short nPort = ( argc >= 2 ) ? (short)atoi ( argv[1] ) : 7843;
    std::printf ( "=== p2p_debughub - debug-hub-v0 attach, observe, detach (port %d) ===\n", (int)nPort );
    std::fflush ( stdout );

    // ---- Provisioning ---------------------------------------------------
    const std::string sSec = MakeSecDir ( "p2p_debughub" );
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

    if ( !StartupP2Pmsg ( 16 ) ) { std::printf ( "SETUP: StartupP2Pmsg failed\n" ); return 2; }
    WSADATA oWsa;
    WSAStartup ( MAKEWORD(2,2), &oWsa );

    Check ( IsP2PmsgHubInProcess ( sDebugAddr.c_str ( ) ) == TRUE, "the debug hub started inside StartupP2Pmsg" );

    int nExit = 2;
    {
        NodeHub oNode;
        oNode.RequireAuth ( false );            // no links: nothing to authenticate
        oNode.RequireSeal ( false );
        HANDLE hNode = oNode.SpawnHub ( );

        Adapter oAdapter;
        if ( oAdapter.SetIdentity ( sAdapterKey.c_str ( ) ) != p2pcng::IdOk ||
             oAdapter.SetAllowList ( sAdapterAcl.c_str ( ) ) != p2pcng::IdOk )
        { std::printf ( "SETUP: adapter auth configuration failed\n" ); return 2; }
        oAdapter.RequireAuth ( true );
        oAdapter.RequireRevocation ( false );
        oAdapter.RequireSeal ( false );
        HANDLE hAdapter = oAdapter.SpawnHub ( );
        P2PeerConWsa *pCon = P2PeerConWsa::ClientFactory ( sDebugAddr.c_str ( ), L"127.0.0.1", nPort );
        if ( !hNode || !hAdapter || !pCon ) { std::printf ( "SETUP: hubs did not start\n" ); return 2; }
        oAdapter.PostP2PeerCon ( pCon );

        if ( !oAdapter.WaitLogin ( 15000 ) )
        {
            std::printf ( "\nRESULT: INCONCLUSIVE - the adapter never logged in to the debug hub\n" );
            nExit = 3;
        }
        else
        {
            Check ( true, "adapter logged in (RequireAuth on both ends)" );
            std::vector<Record> v;

            // DbgHello
            bool b = oAdapter.Request ( sDebugAddr, L"DbgHello", "", v );
            Check ( b, "DbgHello answered" );
            Check ( b && Has ( v, { "hello", "kgn-attach", "2", std::to_string ( GetCurrentProcessId ( ) ) } ),
                    "hello kgn-attach 2 <pid>" );
            Check ( b && [&] { for ( const Record& r : v ) if ( r.size ( ) >= 6 && r[0] == "hello" && r[5] == "DbgTest.Node" ) return true; return false; } ( ),
                    "hello names DbgTest.Node as the root address" );
            Check ( b && Has ( v, { "cap", "tree", "pumps", "watch", "decode" } ), "cap tree pumps watch decode" );

            // DbgTree
            b = oAdapter.Request ( sDebugAddr, L"DbgTree", "", v );
            const std::string sNodeId = std::to_string ( (unsigned long)oNode.GetHubID ( ) );
            Check ( b && Has ( v, { "node", sNodeId, "DbgTest.Node", "Node", "NodeHub" } ), "DbgTree lists the node hub" );
            Check ( b && !v.empty ( ) && v[0].size ( ) >= 6 && v[0][0] == "node" && v[0][2] == "DbgTest.Node" && v[0][5] == "0",
                    "DbgTree starts with the root, DbgTest.Node, at 0 hops" );
            Check ( b && [&] { for ( const Record& r : v ) if ( r.size ( ) >= 5 && r[0] == "node" && r[2] == N ( sDebugAddr.c_str ( ) ) && r[4] == "P2PeerDebug" ) return true; return false; } ( ),
                    "DbgTree lists the debug hub, class P2PeerDebug" );
            for ( const Record& r : v )
            {
                std::string s;
                for ( const std::string& f : r ) s += f + " | ";
                std::printf ( "           tree: %s\n", s.c_str ( ) );
            }

            // DbgPumps
            b = oAdapter.Request ( sDebugAddr, L"DbgPumps", "", v );
            Check ( b && Has ( v, { "hub", sNodeId, "DbgTest.Node" } ), "DbgPumps has a hub record for the node hub" );
            Check ( b && Has ( v, { "pump", sNodeId, sNodeId, "DbgTest.Node" } ), "DbgPumps has the node hub's pump" );
            bool bSelfPump = false;
            for ( const Record& r : v )
                if ( r.size ( ) >= 6 && r[0] == "pump" && r[3] == N ( sDebugAddr.c_str ( ) ) && r[5] == "P2PeerDebug" )
                    bSelfPump = true;
            Check ( b && bSelfPump, "DbgPumps lists the debug hub's own pump as P2PeerDebug" );

            // DbgWatch 1, then 10,000 messages
            b = oAdapter.Request ( sDebugAddr, L"DbgWatch", "1", v );
            Check ( b && Has ( v, { "watching", "1" } ), "DbgWatch 1 -> watching 1" );
            for ( int k = 0; k < kCount; ++k )
                oNode.PostP2PeerMsg ( MakePing ( k ) );
            Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) >= kCount; }, 60000 ), "node hub handled 10,000 messages" );

            // Collect until every message is accounted for, or the stream goes quiet
            std::map<int, int>  mapSeen;
            long long           nDropped = 0, nBadFields = 0, nOther = 0;
            unsigned long long  nLastSeq = 0;
            bool                bSeqOk = true;
            auto drain = [&] ( )
            {
                for ( const Record& r : oAdapter.TakeTraffic ( ) )
                {
                    if ( r.empty ( ) ) continue;
                    if ( r[0] == "dropped" && r.size ( ) >= 2 ) { nDropped += std::stoll ( r[1] ); continue; }
                    if ( r[0] != "msg" || r.size ( ) < 9 ) continue;
                    const unsigned long long nSeq = std::stoull ( r[1] );
                    if ( nSeq <= nLastSeq ) bSeqOk = false;
                    nLastSeq = nSeq;
                    if ( r[6] != "DbgTestPing" ) { ++nOther; continue; }
                    // fields: i:int32=<k>;s:wstr=v<k>
                    const std::string& f = r[7];
                    const size_t a = f.find ( "i:int32=" ), c = f.find ( ";s:wstr=v" );
                    if ( r[2] != "DbgTest.Node" || ( r[3] != "dispatch" && r[3] != "inline" ) ||
                         r[4] != "DbgTest.Node" || r[5] != "DbgTest.Node" ||
                         a != 0 || c == std::string::npos )
                    { if ( ++nBadFields <= 3 ) std::printf ( "           bad record: %s | %s | %s\n", r[2].c_str ( ), r[3].c_str ( ), f.c_str ( ) ); continue; }
                    const int k  = std::stoi ( f.substr ( 8, c - 8 ) );
                    const int k2 = std::stoi ( f.substr ( c + 9 ) );
                    if ( k != k2 ) { ++nBadFields; continue; }
                    ++mapSeen[k];
                }
            };
            size_t nLastMsgs = (size_t)-1;
            const ULONGLONG t0 = GetTickCount64 ( );
            for ( ;; )
            {
                Sleep ( 250 );
                drain ( );
                const size_t nMsgs = oAdapter.TrafficMessages ( );
                if ( (long long)mapSeen.size ( ) + nDropped >= kCount && nMsgs == nLastMsgs ) break;
                if ( nMsgs == nLastMsgs && GetTickCount64 ( ) - t0 > 5000 ) break;
                if ( GetTickCount64 ( ) - t0 > 60000 ) break;
                nLastMsgs = nMsgs;
            }
            long long nDup = 0;
            for ( const auto& e : mapSeen ) if ( e.second != 1 ) ++nDup;
            std::printf ( "           seen %zu distinct, dropped %lld, duplicates %lld, bad %lld, other %lld,"
                          " DbgTraffic messages %zu, largest payload %zu bytes\n",
                          mapSeen.size ( ), nDropped, nDup, nBadFields, nOther,
                          oAdapter.TrafficMessages ( ), oAdapter.MaxPayload ( ) );
            Check ( (long long)mapSeen.size ( ) + nDropped >= kCount, "every message is a msg record or counted in dropped" );
            Check ( mapSeen.size ( ) > 0, "at least one message was observed" );
            Check ( nDup == 0, "no message reported twice" );
            Check ( nBadFields == 0, "decoded fields match what was sent" );
            Check ( bSeqOk, "seq is monotonic" );
            Check ( oAdapter.MaxPayload ( ) <= 60000, "no payload above 60000 bytes" );

            // DbgWatch 0, DbgBye
            b = oAdapter.Request ( sDebugAddr, L"DbgWatch", "0", v );
            Check ( b && Has ( v, { "watching", "0" } ), "DbgWatch 0 -> watching 0" );
            b = oAdapter.Request ( sDebugAddr, L"DbgNoSuch", "", v );
            Check ( b && Has ( v, { "error", "unknown" } ), "an unknown request gets error unknown" );
            b = oAdapter.Request ( sDebugAddr, L"DbgBye", "", v );
            Check ( b && Has ( v, { "bye" } ), "DbgBye -> bye" );
            Check ( oAdapter.WaitClosed ( 5000 ), "the debug hub closed the link after bye" );

            // The node keeps working
            const int nBefore = oNode.m_nPings.load ( );
            for ( int k = 0; k < 100; ++k )
                oNode.PostP2PeerMsg ( MakePing ( k ) );
            Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) >= nBefore + 100; }, 10000 ),
                    "the node hub keeps working after detach" );

            // Reattach straight after bye, as a debugger restart does. Found by the
            // TargetcoreTools Phase 2 gate (DapAttachGateTest, 11 Dec 2026): after
            // DbgBye the debug hub closed "the adapter connection" by its ID 200 ms
            // later, and when the adapter had already gone and another attached in
            // that window, the close hit the NEW link - the node took it as a
            // detach and stopped watching. The adapter closes first here (its hub
            // ends straight after the bye reply), which leaves that close pending.
            oAdapter.CloseHub ( );
            WaitForSingleObject ( hAdapter, 5000 );
            CloseHandle ( hAdapter );
            hAdapter = nullptr;
            ReattachPhase ( sDebugAddr, sAdapterKey, sAdapterAcl, nPort, oNode );

            nExit = g_nFail ? 1 : 0;
            std::printf ( "\nRESULT: %s (%d check(s) failed)\n", nExit ? "FAIL" : "PASS", g_nFail );
        }

        oAdapter.CloseHub ( );
        if ( hAdapter )
        {
            WaitForSingleObject ( hAdapter, 5000 );
            CloseHandle ( hAdapter );
        }
        oNode.CloseHub ( );
        WaitForSingleObject ( hNode, 5000 );
        CloseHandle ( hNode );
    }

    WSACleanup ( );
    CleanupP2Pmsg ( );                          // stops the debug hub too
    RemoveSecDir ( sSec );
    return nExit;
}
