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
// p2p_debughub_hold.cpp - debug-hub-v1 (D2: break and step), in one process.
// Built only with P2P_DEBUG_HUB (TargetcoreTools/docs/debug-hub-v1.md).
//
//   1. Same set-up as p2p_debughub: a debug hub from the environment, a node
//      hub DbgTest.Node, an adapter hub that logs in with RequireAuth on.
//   2. hello's cap has break and step.
//   3. Break: DbgBreak on DbgTestPing; a ping is held BEFORE its handler
//      runs (the handler count does not move), the stop record names the
//      node hub's pump, reason break and the decoded fields; DbgHeld lists it.
//   4. Step: with the breakpoint cleared, step dispatches the held ping and
//      stops the pump at its next message (reason step); continue <thread>
//      lets that one through and nothing stops after it.
//   5. Pause: DbgPause stops the next ping (reason pause); continue all
//      releases it.
//   6. Errors: step on a thread that is not held, a malformed DbgResume.
//   7. Detach releases: a ping held when DbgBye arrives is handled, and the
//      breakpoint is gone (the next ping is not held). The same when the
//      adapter's link closes without a bye.
//   8. P2P_DEBUG_HUB_HOLD=off (after a restart of the library): cap has no
//      break or step, and DbgBreak / DbgPause are unknown requests.
//   Not covered: the safe-mode refusal (error unsafe) needs an RS-232 or
//   DMX512 connection in the process, which this harness cannot open.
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

static int g_nFail = 0;
static void Check ( bool b, const char *pszWhat )
{
    std::printf ( "[debughub_hold] %s: %s\n", b ? "ok  " : "FAIL", pszWhat );
    std::fflush ( stdout );
    if ( !b ) ++g_nFail;
}

class NodeHub : public P2PeerHub
{
public:
    NodeHub ( ) : P2PeerHub ( kNodeAddr ) {}
    virtual ~NodeHub ( ) { CloseHub ( ); }
    std::atomic<int> m_nPings { 0 };
    std::atomic<int> m_nLast  { -1 };
protected:
    virtual msgRESULT On_P2PeerMsg ( P2PaddrSTR strP2Paddr, UINT nCode, P2Pmsg_t nMsg
                                   , P2PeerMsg *pMsg, void *pvExtra
                                   , P2P_MSGHANDLERINFO *pHandlerInfo ) override
    {
        if ( pMsg && pMsg->c_name ( ) && wcscmp ( pMsg->c_name ( ), kPing ) == 0 )
        {
            P3PmsgCurs oCurs ( pMsg->r_datn ( ) );
            INT64 k = -1;
            bool  bUnsigned = false;
            if ( oCurs.Goto ( 0 ) )
                oCurs.r_data ( ).ReadAnyInt ( k, bUnsigned );
            m_nLast.store ( (int)k );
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

static std::string Join ( const Record& r )
{
    std::string s;
    for ( const std::string& f : r ) s += f + " | ";
    return s;
}

//  stop <hold> <thread> <hub> <action> <reason> <src> <dst> <topic> <fields>
static bool IsStopOf ( const Record& r, const char *pszKind, const std::string& sThread
                     , const char *pszReason, int k )
{
    const std::string sFields = "i:int32=" + std::to_string ( k ) + ";s:wstr=v" + std::to_string ( k );
    return r.size ( ) >= 10 && r[0] == pszKind && r[2] == sThread && r[3] == "DbgTest.Node"
        && ( r[4] == "dispatch" || r[4] == "inline" ) && r[5] == pszReason
        && r[6] == "DbgTest.Node" && r[7] == "DbgTest.Node" && r[8] == "DbgTestPing" && r[9] == sFields;
}

//  Waits for exactly one stop; prints and returns it (empty on a timeout)
static Record OneStop ( Adapter& a, DWORD ms = 5000 )
{
    std::vector<Record> v;
    if ( !a.WaitStops ( v, ms ) )
        return Record ( );
    for ( const Record& r : v )
        std::printf ( "           stop: %s\n", Join ( r ).c_str ( ) );
    return v.size ( ) == 1 ? v[0] : Record ( );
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

static void Run ( Adapter& a, const std::wstring& sDebugAddr, NodeHub& oNode, const std::string& sKey
                , const std::string& sAcl, short nPort )
{
    std::vector<Record> v;
    const std::string sNodeId = std::to_string ( (unsigned long)oNode.GetHubID ( ) );

    // 2. cap
    bool b = a.Request ( sDebugAddr, L"DbgHello", "", v );
    Check ( b && Has ( v, { "cap", "tree", "pumps", "watch", "decode", "break", "step" } ),
            "cap tree pumps watch decode break step" );

    // 3. Break
    b = a.Request ( sDebugAddr, L"DbgBreak", "bp\tDbgTestPing\n", v );
    Check ( b && Has ( v, { "armed", "1" } ), "DbgBreak bp DbgTestPing -> armed 1" );
    oNode.PostP2PeerMsg ( MakePing ( 1 ) );
    Record r = OneStop ( a );
    Check ( IsStopOf ( r, "stop", sNodeId, "break", 1 ),
            "ping 1 stops: node pump, reason break, src/dst/topic, decoded fields" );
    const std::string sHold1 = r.size ( ) > 1 ? r[1] : "";
    Sleep ( 300 );
    Check ( oNode.m_nPings.load ( ) == 0, "the held ping's handler has not run" );
    oNode.PostP2PeerMsg ( MakePing ( 2 ) );         // queues behind the hold
    Sleep ( 200 );
    Check ( oNode.m_nPings.load ( ) == 0, "a ping behind the held one waits too" );

    b = a.Request ( sDebugAddr, L"DbgHeld", "", v );
    Check ( b && Has ( v, { "pausing", "0" } ), "DbgHeld: pausing 0" );
    Check ( b && [&] { for ( const Record& x : v ) if ( IsStopOf ( x, "held", sNodeId, "break", 1 ) && x[1] == sHold1 ) return true; return false; } ( ),
            "DbgHeld lists the held ping under the stop's hold ID" );

    // 4. Step, with the breakpoint cleared so the next stop is the step's own
    b = a.Request ( sDebugAddr, L"DbgBreak", "", v );
    Check ( b && Has ( v, { "armed", "0" } ), "DbgBreak (empty) -> armed 0" );
    Check ( oNode.m_nPings.load ( ) == 0, "clearing the breakpoints does not release a hold" );
    b = a.Request ( sDebugAddr, L"DbgResume", "step\t" + sNodeId + "\n", v );
    Check ( b && Has ( v, { "resumed", "1" } ), "DbgResume step <thread> -> resumed 1" );
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 1; }, 5000 ) && oNode.m_nLast.load ( ) == 1,
            "step: the held ping 1 is handled" );
    r = OneStop ( a );
    Check ( IsStopOf ( r, "stop", sNodeId, "step", 2 ), "step: the pump stops at its next message, ping 2, reason step" );
    Check ( r.size ( ) > 1 && r[1] != sHold1, "the second stop has a new hold ID" );
    Sleep ( 200 );
    Check ( oNode.m_nPings.load ( ) == 1, "ping 2 is held, not handled" );

    b = a.Request ( sDebugAddr, L"DbgResume", "continue\t" + sNodeId + "\n", v );
    Check ( b && Has ( v, { "resumed", "1" } ), "DbgResume continue <thread> -> resumed 1" );
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 2; }, 5000 ), "continue: ping 2 is handled" );
    oNode.PostP2PeerMsg ( MakePing ( 3 ) );
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 3; }, 5000 ), "after continue, ping 3 runs straight through" );
    Sleep ( 200 );
    Check ( a.TakeStops ( ).empty ( ), "no stop after continue with nothing armed" );

    // 5. Pause
    b = a.Request ( sDebugAddr, L"DbgPause", "", v );
    Check ( b && Has ( v, { "pausing", "1" } ), "DbgPause -> pausing 1" );
    oNode.PostP2PeerMsg ( MakePing ( 4 ) );
    r = OneStop ( a );
    Check ( IsStopOf ( r, "stop", sNodeId, "pause", 4 ), "pause: ping 4 stops, reason pause" );
    Sleep ( 200 );
    Check ( oNode.m_nPings.load ( ) == 3, "pause: ping 4 is not handled" );
    b = a.Request ( sDebugAddr, L"DbgHeld", "", v );
    Check ( b && Has ( v, { "pausing", "1" } ), "DbgHeld: pausing 1" );
    b = a.Request ( sDebugAddr, L"DbgResume", "continue\tall\n", v );
    Check ( b && Has ( v, { "resumed", "1" } ), "DbgResume continue all -> resumed 1" );
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 4; }, 5000 ), "continue all: ping 4 is handled" );
    oNode.PostP2PeerMsg ( MakePing ( 5 ) );
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 5; }, 5000 ), "continue all cleared pause: ping 5 runs through" );

    // 6. Errors
    b = a.Request ( sDebugAddr, L"DbgResume", "step\t" + sNodeId + "\n", v );
    Check ( b && Has ( v, { "error", "unknown" } ), "step on a thread that is not held -> error unknown" );
    b = a.Request ( sDebugAddr, L"DbgResume", "jump\t1\n", v );
    Check ( b && Has ( v, { "error", "unknown" } ), "a malformed DbgResume -> error unknown" );
    b = a.Request ( sDebugAddr, L"DbgResume", "continue\t" + sNodeId + "\n", v );
    Check ( b && Has ( v, { "resumed", "0" } ), "continue on a thread that is not held -> resumed 0" );

    // 7a. DbgBye releases a hold and clears the breakpoints
    b = a.Request ( sDebugAddr, L"DbgBreak", "bp\tDbgTestPing\n", v );
    Check ( b && Has ( v, { "armed", "1" } ), "DbgBreak again -> armed 1" );
    oNode.PostP2PeerMsg ( MakePing ( 6 ) );
    r = OneStop ( a );
    Check ( IsStopOf ( r, "stop", sNodeId, "break", 6 ), "ping 6 stops on the breakpoint" );
    b = a.Request ( sDebugAddr, L"DbgBye", "", v );
    Check ( b && Has ( v, { "bye" } ), "DbgBye -> bye" );
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 6; }, 5000 ), "bye: the held ping 6 is handled" );
    oNode.PostP2PeerMsg ( MakePing ( 7 ) );
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 7; }, 5000 ), "bye cleared the breakpoint: ping 7 runs through" );
    Check ( a.WaitClosed ( 5000 ), "the debug hub closed the link after bye" );

    // 7b. A link that closes without a bye releases too
    Adapter a2;
    HANDLE  h2 = nullptr;
    const bool bIn = StartAdapter ( a2, h2, sKey, sAcl, sDebugAddr, nPort );
    Check ( bIn, "a second adapter logs in" );
    if ( bIn )
    {
        b = a2.Request ( sDebugAddr, L"DbgBreak", "bp\tDbgTestPing\n", v );
        Check ( b && Has ( v, { "armed", "1" } ), "second adapter: armed 1" );
        oNode.PostP2PeerMsg ( MakePing ( 8 ) );
        r = OneStop ( a2 );
        Check ( IsStopOf ( r, "stop", sNodeId, "break", 8 ), "ping 8 stops for the second adapter" );
        Sleep ( 200 );
        Check ( oNode.m_nPings.load ( ) == 7, "ping 8 is held" );
    }
    StopAdapter ( a2, h2 );                     // no bye: the link just goes
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 8; }, 10000 ), "link lost: the held ping 8 is handled" );
    oNode.PostP2PeerMsg ( MakePing ( 9 ) );
    Check ( WaitFor ( [&] { return oNode.m_nPings.load ( ) == 9; }, 5000 ), "link lost cleared the breakpoint: ping 9 runs through" );
}

int main ( int argc, char *argv[] )
{
    const short nPort = ( argc >= 2 ) ? (short)atoi ( argv[1] ) : 7866;
    std::printf ( "=== p2p_debughub_hold - debug-hub-v1 break, step, pause, release (port %d) ===\n", (int)nPort );
    std::fflush ( stdout );

    const std::string sSec = MakeSecDir ( "p2p_debughub_hold" );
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
    SetEnvironmentVariableW ( L"P2P_DEBUG_HUB_HOLD", nullptr );    // the default, safe

    if ( !StartupP2Pmsg ( 16 ) ) { std::printf ( "SETUP: StartupP2Pmsg failed\n" ); return 2; }
    WSADATA oWsa;
    WSAStartup ( MAKEWORD(2,2), &oWsa );

    int nExit = 2;
    {
        NodeHub oNode;
        oNode.RequireAuth ( false );
        oNode.RequireSeal ( false );
        HANDLE hNode = oNode.SpawnHub ( );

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
            Run ( oAdapter, sDebugAddr, oNode, sAdapterKey, sAdapterAcl, nPort );
            nExit = g_nFail ? 1 : 0;
            std::printf ( "\nRESULT: %s (%d check(s) failed)\n", nExit ? "FAIL" : "PASS", g_nFail );
        }

        StopAdapter ( oAdapter, hAdapter );
        oNode.CloseHub ( );
        WaitForSingleObject ( hNode, 5000 );
        CloseHandle ( hNode );
    }
    CleanupP2Pmsg ( );

    // 8. Holds off
    if ( nExit != 3 )
    {
        SetEnvironmentVariableW ( L"P2P_DEBUG_HUB_HOLD", L"off" );
        if ( !StartupP2Pmsg ( 16 ) ) { std::printf ( "SETUP: StartupP2Pmsg (holds off) failed\n" ); return 2; }
        Adapter oAdapter;
        HANDLE  hAdapter = nullptr;
        const bool bIn = StartAdapter ( oAdapter, hAdapter, sAdapterKey, sAdapterAcl, sDebugAddr, nPort );
        Check ( bIn, "holds off: the adapter logs in" );
        if ( bIn )
        {
            std::vector<Record> v;
            bool b = oAdapter.Request ( sDebugAddr, L"DbgHello", "", v );
            Check ( b && Has ( v, { "cap", "tree", "pumps", "watch", "decode" } ) &&
                    ![&] { for ( const Record& r : v ) for ( const std::string& f : r ) if ( f == "break" || f == "step" ) return true; return false; } ( ),
                    "holds off: cap has no break or step" );
            b = oAdapter.Request ( sDebugAddr, L"DbgBreak", "bp\tDbgTestPing\n", v );
            Check ( b && Has ( v, { "error", "unknown" } ), "holds off: DbgBreak -> error unknown" );
            b = oAdapter.Request ( sDebugAddr, L"DbgPause", "", v );
            Check ( b && Has ( v, { "error", "unknown" } ), "holds off: DbgPause -> error unknown" );
        }
        StopAdapter ( oAdapter, hAdapter );
        CleanupP2Pmsg ( );
        SetEnvironmentVariableW ( L"P2P_DEBUG_HUB_HOLD", nullptr );
        nExit = g_nFail ? 1 : 0;
        std::printf ( "\nRESULT (with holds off): %s (%d check(s) failed)\n", nExit ? "FAIL" : "PASS", g_nFail );
    }

    WSACleanup ( );
    RemoveSecDir ( sSec );
    return nExit;
}
