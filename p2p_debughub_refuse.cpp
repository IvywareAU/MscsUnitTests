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
// p2p_debughub_refuse.cpp - debug-hub-v0 refusals. Built only with
// P2P_DEBUG_HUB (TargetcoreTools/docs/debug-hub-v0.md).
//
//   1. With the port set, the debug hub listens (a plain TCP connect reaches
//      it), but an adapter whose key is NOT on its allow-list never logs in
//      and never gets an answer.
//   2. With P2P_DEBUG_HUB_PORT unset, a restarted environment has no debug
//      hub and nothing listens on the port.
//   3. With the port set but no allow.txt, StartupP2Pmsg still succeeds, the
//      debug hub stays down (one stderr line) and nothing listens.
//
// Exit code: 0 pass, 1 fail, 2 setup, 3 inconclusive.
//
#include "stdafx.h"
#include "p2p_debughub_common.h"

using namespace dbgtest;

static int g_nFail = 0;
static void Check ( bool b, const char *pszWhat )
{
    std::printf ( "[debughub_refuse] %s: %s\n", b ? "ok  " : "FAIL", pszWhat );
    std::fflush ( stdout );
    if ( !b ) ++g_nFail;
}

int main ( int argc, char *argv[] )
{
    const short nPort = ( argc >= 2 ) ? (short)atoi ( argv[1] ) : 7861;
    std::printf ( "=== p2p_debughub_refuse - debug-hub-v0 refusals (port %d) ===\n", (int)nPort );
    std::fflush ( stdout );

    const std::string  sSec       = MakeSecDir ( "p2p_debughub_refuse" );
    const std::wstring sDebugAddr = DefaultDebugAddr ( );
    unsigned char pubDebug[p2pcng::kEcdsaPubLen], pubListed[p2pcng::kEcdsaPubLen], pubOther[p2pcng::kEcdsaPubLen];
    const std::string sOtherKey   = sSec + "\\other.key";
    const std::string sAdapterAcl = sSec + "\\adapter.allow";
    // allow.txt names adapter.key; the adapter below presents other.key
    if ( !MakeIdentity ( sSec + "\\debug.key", pubDebug ) ||
         !MakeIdentity ( sSec + "\\adapter.key", pubListed ) ||
         !MakeIdentity ( sOtherKey, pubOther ) ||
         p2pcng::AppendAllowList ( ( sSec + "\\allow.txt" ).c_str ( ), "TargetcoreTools.Debugger", pubListed ) != p2pcng::IdOk ||
         p2pcng::AppendAllowList ( sAdapterAcl.c_str ( ), N ( sDebugAddr.c_str ( ) ).c_str ( ), pubDebug ) != p2pcng::IdOk )
    {
        std::printf ( "SETUP: key or allow-list provisioning failed\n" );
        RemoveSecDir ( sSec );
        return 2;
    }

    WSADATA oWsa;
    WSAStartup ( MAKEWORD(2,2), &oWsa );

    // ---- 1. an adapter key that is not on the allow-list ----------------
    SetEnvironmentVariableW ( L"P2P_DEBUG_HUB_PORT", std::to_wstring ( nPort ).c_str ( ) );
    SetEnvironmentVariableW ( L"P2P_DEBUG_HUB_SEC", std::wstring ( sSec.begin ( ), sSec.end ( ) ).c_str ( ) );
    if ( !StartupP2Pmsg ( 16 ) ) { std::printf ( "SETUP: StartupP2Pmsg failed\n" ); return 2; }

    const bool bUp = IsP2PmsgHubInProcess ( sDebugAddr.c_str ( ) ) == TRUE;
    Sleep ( 300 );
    const bool bListens = TcpConnects ( nPort );
    Check ( bUp,      "control: with the port set, the debug hub is up" );
    Check ( bListens, "control: with the port set, the port accepts a connection" );
    if ( !bUp || !bListens )
    {
        CleanupP2Pmsg ( );
        WSACleanup ( );
        RemoveSecDir ( sSec );
        std::printf ( "\nRESULT: INCONCLUSIVE - the debug hub did not come up, so the refusal proves nothing\n" );
        return 3;
    }
    Sleep ( 300 );                              // let the bare socket's close land
    {
        Adapter oAdapter;
        if ( oAdapter.SetIdentity ( sOtherKey.c_str ( ) ) != p2pcng::IdOk ||
             oAdapter.SetAllowList ( sAdapterAcl.c_str ( ) ) != p2pcng::IdOk )
        { std::printf ( "SETUP: adapter auth configuration failed\n" ); return 2; }
        oAdapter.RequireAuth ( true );
        oAdapter.RequireRevocation ( false );
        oAdapter.RequireSeal ( false );
        HANDLE h = oAdapter.SpawnHub ( );
        P2PeerConWsa *pCon = P2PeerConWsa::ClientFactory ( sDebugAddr.c_str ( ), L"127.0.0.1", nPort );
        if ( !h || !pCon ) { std::printf ( "SETUP: adapter did not start\n" ); return 2; }
        oAdapter.PostP2PeerCon ( pCon );

        Check ( !oAdapter.WaitLogin ( 8000 ), "an adapter key not on allow.txt cannot attach" );
        std::vector<Record> v;
        Check ( !oAdapter.Request ( sDebugAddr, L"DbgHello", "", v, 3000 ), "...and gets no answer to DbgHello" );

        oAdapter.CloseHub ( );
        WaitForSingleObject ( h, 5000 );
        CloseHandle ( h );
    }
    CleanupP2Pmsg ( );

    // ---- 2. P2P_DEBUG_HUB_PORT unset: nothing listens -------------------
    SetEnvironmentVariableW ( L"P2P_DEBUG_HUB_PORT", NULL );
    if ( !StartupP2Pmsg ( 16 ) ) { std::printf ( "SETUP: second StartupP2Pmsg failed\n" ); return 2; }
    Sleep ( 300 );
    Check ( IsP2PmsgHubInProcess ( sDebugAddr.c_str ( ) ) != TRUE, "port unset: no debug hub" );
    Check ( !TcpConnects ( nPort ), "port unset: nothing listens on the port" );
    CleanupP2Pmsg ( );

    // ---- 3. port set, but no allow.txt: the hub cannot arm ---------------
    // The node starts anyway; the debug hub writes one stderr line and stays
    // down (spec §1 "Activation")
    DeleteFileA ( ( sSec + "\\allow.txt" ).c_str ( ) );
    SetEnvironmentVariableW ( L"P2P_DEBUG_HUB_PORT", std::to_wstring ( nPort ).c_str ( ) );
    Check ( StartupP2Pmsg ( 16 ) == TRUE, "no allow.txt: StartupP2Pmsg still succeeds" );
    Sleep ( 300 );
    Check ( IsP2PmsgHubInProcess ( sDebugAddr.c_str ( ) ) != TRUE, "no allow.txt: no debug hub" );
    Check ( !TcpConnects ( nPort ), "no allow.txt: nothing listens on the port" );
    CleanupP2Pmsg ( );

    WSACleanup ( );
    RemoveSecDir ( sSec );
    std::printf ( "\nRESULT: %s (%d check(s) failed)\n", g_nFail ? "FAIL" : "PASS", g_nFail );
    return g_nFail ? 1 : 0;
}
