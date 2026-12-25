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
//
// p2p_pipedial.cpp -- how soon does a pipe client get in when its first try fails?
//
// Until Targetcore 4.1.0 a P2PeerConPipe client that could not open the pipe waited
// the same 20 s a TCP client waits. Two ordinary situations fail that way, and
// neither is a fault (measured 2026-12-25, Windows Release):
//   - BUSY    a service has one free instance at a time, so of two clients arriving
//             together the second finds none. 2 clients: 20 s for the second, 3 runs
//             of 3. 20 clients: median 40 s, slowest 160 s, because the losers all
//             waited the same time and collided again.
//   - ABSENT  the client starts first, or the server restarts: 19 s.
//
// One phase per ctest entry, so they run side by side:
//   burst [rounds]  20 clients at once; every one logged in within 5 s
//   absent          a client started 3.5 s before its server is in within 3 s of it,
//                   and the missing pipe was reported ONCE, not on every attempt;
//                   then the server restarts, and the client is back within 3 s
//   delay           a client whose application chose m_uAutoRestart = 3000 is left
//                   with 3000: no second attempt in 2.5 s
//   taken           (Windows) a second service on a name in use is refused, and every
//                   client reaches the first one
// --shm runs a phase on P2PeerConShm, which inherits the pipe's dialling.
//
// Verdict = process EXIT CODE: 0 PASS | 1 FAIL | 3 INCONCLUSIVE (setup)
//
#include "stdafx.h"

#include "P2Pwin32.h"
#include "P2PeerHub.h"
#include "P2PeerConPipe.h"
#include "P2PeerConShm.h"
#include "P2PeerioShm.h"
#include "P2PeerMsg.h"
#include "Msgexception.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

static std::wstring g_pipe;
static bool         g_shm = false;

//  steady_clock: the Linux platform layer has no GetTickCount64.
static ULONGLONG NowMs ( )
{
    using namespace std::chrono;
    return (ULONGLONG)duration_cast<milliseconds> ( steady_clock::now ( ).time_since_epoch ( ) ).count ( );
}

class Hub : public P2PeerHub
{
public:
    std::atomic<int>       acks { 0 }, startups { 0 }, closes { 0 }, accepts { 0 };
    std::atomic<ULONGLONG> tAck { 0 };

    explicit Hub ( const wchar_t *a ) : P2PeerHub ( a ) { RequireAuth ( false ); RequireSeal ( false ); }
    virtual ~Hub ( ) { CloseHub ( ); }

protected:
    conRESULT On_ConStartup ( P2PeerCon *c ) override { startups++; return P2PeerHub::On_ConStartup ( c ); }
    conRESULT On_ConAccept  ( P2PeerCon *c ) override { accepts++;  return P2PeerHub::On_ConAccept ( c ); }
    conRESULT On_ConClose   ( P2PeerCon *c ) override { closes++;   return P2PeerHub::On_ConClose ( c ); }
    conRESULT On_ConLoginAck ( P2PeerCon *c, P2PaddrSTR a, P2PaddrSTR b, const void *p, P2Psize_t n ) override
    {
        conRESULT r = P2PeerHub::On_ConLoginAck ( c, a, b, p, n );
        tAck = NowMs ( );
        acks++;
        return r;
    }
};

//  A client that counts how often a failed open is about to be SHOWN: the base's
//  OnClose() asks HasDroppedOut() exactly when it still holds an event to display
static std::atomic<int> g_shownAbsent { 0 };
template <class Base>
class CountingClient : public Base
{
public:
    CountingClient ( const wchar_t *that, const wchar_t *pipe, P2Peerio *io )
    {
        this->m_oThatP2Paddr   = that;
        this->m_eP2PeerConMode = P2PeerCon_CLIENT;
        this->m_sPipename      = pipe;
        this->SetP2Peerio ( io );
    }
    bool HasDroppedOut ( HRESULT hr ) override
    {
        if ( hr == ERROR_FILE_NOT_FOUND ) g_shownAbsent++;
        return Base::HasDroppedOut ( hr );
    }
};

static P2PeerCon *Client ( )
{
    if ( g_shm ) return new CountingClient<P2PeerConShm>  ( L"Dial.Server", g_pipe.c_str ( ), new P2PeerioShm ( ) );
    return              new CountingClient<P2PeerConPipe> ( L"Dial.Server", g_pipe.c_str ( ), new P2Peerio ( ) );
}
static P2PeerCon *Service ( )
{
    if ( g_shm ) return P2PeerConShm::ServiceFactory  ( L"Dial.*", g_pipe.c_str ( ) );
    return              P2PeerConPipe::ServiceFactory ( L"Dial.*", g_pipe.c_str ( ) );
}

static void Close ( HANDLE h ) { if ( h ) CloseHandle ( h ); }

static std::unique_ptr<Hub> Start ( const wchar_t *addr, P2PeerCon *con )
{
    auto h = std::make_unique<Hub> ( addr );
    HANDLE t = h->SpawnHub ( );
    if ( !t ) { std::printf ( "SETUP: SpawnHub\n" ); std::exit ( 3 ); }
    Close ( t );
    if ( con && !h->PostP2PeerCon ( con ) ) { std::printf ( "SETUP: PostP2PeerCon\n" ); std::exit ( 3 ); }
    return h;
}

static bool WaitFor ( const std::atomic<int> &n, int want, DWORD ms )
{
    const ULONGLONG t0 = NowMs ( );
    while ( n.load ( ) < want )
    {
        if ( NowMs ( ) - t0 > ms ) return false;
        Sleep ( 5 );
    }
    return true;
}

static int Burst ( int rounds )
{
    const int   N        = 20;
    const DWORD kLimitMs = 5000;
    int rc = 0;
    for ( int r = 0; r < rounds; ++r )
    {
        auto server = Start ( L"Dial.Server", Service ( ) );
        Sleep ( 300 );
        std::vector<std::unique_ptr<Hub>> c;
        for ( int i = 0; i < N; ++i )
            c.push_back ( Start ( ( L"Dial.C" + std::to_wstring ( i ) ).c_str ( ), nullptr ) );

        const ULONGLONG t0 = NowMs ( );
        for ( auto &h : c ) h->PostP2PeerCon ( Client ( ) );

        int late = 0, tries = 0;
        std::vector<long long> ms;
        for ( auto &h : c )
        {
            const ULONGLONG spent = NowMs ( ) - t0;
            if ( !WaitFor ( h->acks, 1, spent < kLimitMs ? (DWORD)( kLimitMs - spent ) : 0 ) ) ++late;
            else ms.push_back ( (long long)( h->tAck.load ( ) - t0 ) );
            tries += h->startups.load ( );
        }
        std::sort ( ms.begin ( ), ms.end ( ) );
        std::printf ( "burst %d: %d of %d logged in within %lu ms; median %lld, slowest %lld ms, %d attempts\n",
                      r, N - late, N, (unsigned long)kLimitMs,
                      ms.empty ( ) ? -1 : ms[ms.size ( ) / 2], ms.empty ( ) ? -1 : ms.back ( ), tries );
        std::fflush ( stdout );
        if ( late ) rc = 1;
        for ( auto &h : c ) h->CloseHub ( );
    }
    return rc;
}

static int Absent ( )
{
    int rc = 0;
    auto client = Start ( L"Dial.C0", Client ( ) );
    Sleep ( 3500 );
    const int tries = client->startups.load ( ), shown = g_shownAbsent.load ( );
    std::printf ( "absent: %d attempts in 3.5 s, reported %d time(s)\n", tries, shown );
    //  Linux looks again every 20..200 ms for the first second, before the one report:
    //  a service there has no socket for a moment between one client and the next
#ifdef _WIN32
    const int most = 5;
#else
    const int most = 30;
#endif
    if ( tries < 3 || tries > most ) { std::printf ( "  FAIL: wanted 3 to %d attempts\n", most ); rc = 1; }
    if ( shown != 1 )             { std::printf ( "  FAIL: wanted one report\n" ); rc = 1; }

    ULONGLONG t0 = NowMs ( );
    auto server = Start ( L"Dial.Server", Service ( ) );
    bool in = WaitFor ( client->acks, 1, 3000 );
    std::printf ( "client first: %s %lld ms after the server\n", in ? "logged in" : "NOT logged in",
                  (long long)( NowMs ( ) - t0 ) );
    if ( !in ) return 1;

    server.reset ( );
    Sleep ( 3000 );                            // a retry after 1 s, then Linux's quick second, then the report
    t0 = NowMs ( );
    server = Start ( L"Dial.Server", Service ( ) );
    in = WaitFor ( client->acks, 2, 3000 );
    std::printf ( "server restarted: %s %lld ms after the new one; reported %d time(s) in all\n",
                  in ? "logged in" : "NOT logged in", (long long)( NowMs ( ) - t0 ), g_shownAbsent.load ( ) );
    if ( !in ) rc = 1;
    if ( g_shownAbsent.load ( ) != 2 ) { std::printf ( "  FAIL: a new absence is reported once more\n" ); rc = 1; }
    return rc;
}

static int Delay ( )
{
    P2PeerCon *con = Client ( );
    con->m_uAutoRestart = 3000;
    auto client = Start ( L"Dial.C0", con );
    Sleep ( 2500 );
    const int early = client->startups.load ( );
    const bool again = WaitFor ( client->startups, 2, 2500 );
    std::printf ( "delay 3000 ms: %d attempt(s) in 2.5 s, %s after\n", early, again ? "the next one" : "NONE" );
    return early == 1 && again ? 0 : 1;
}

static int Taken ( )
{
#ifdef _WIN32
    auto first = Start ( L"Dial.Server", Service ( ) );
    Sleep ( 300 );
    auto second = Start ( L"Dial.Second", Service ( ) );
    const bool refused = WaitFor ( second->closes, 1, 3000 );
    std::vector<std::unique_ptr<Hub>> c;
    int in = 0;
    for ( int i = 0; i < 6; ++i )
    {
        c.push_back ( Start ( ( L"Dial.C" + std::to_wstring ( i ) ).c_str ( ), Client ( ) ) );
        if ( WaitFor ( c.back ( )->acks, 1, 3000 ) ) ++in;
    }
    std::printf ( "taken: second service %s, accepted %d; %d of 6 clients in\n",
                  refused ? "refused" : "NOT REFUSED", second->accepts.load ( ), in );
    for ( auto &h : c ) h->CloseHub ( );
    return refused && second->accepts.load ( ) == 0 && in == 6 ? 0 : 1;
#else
    std::printf ( "taken: Windows only, the Linux mapping takes the name over\n" );
    return 3;
#endif
}

int main ( int argc, char *argv[] )
{
    std::string phase;
    int rounds = 3;
    for ( int i = 1; i < argc; ++i )
    {
        if      ( !std::strcmp ( argv[i], "--shm" ) ) g_shm = true;
        else if ( phase.empty ( ) )                   phase = argv[i];
        else                                          rounds = std::atoi ( argv[i] );
    }
    if ( g_shm && !P2PeerConShm::IsSupported ( ) ) { std::printf ( "SETUP: shm unsupported here\n" ); return 3; }
    g_pipe = L"\\\\.\\pipe\\p2pdial_" + std::to_wstring ( (unsigned long)GetCurrentProcessId ( ) );

    if ( !StartupP2Pmsg ( 64 ) ) return 3;
    WSADATA w; WSAStartup ( MAKEWORD ( 2, 2 ), &w );
    int rc = 3;
    if      ( phase == "burst"  ) rc = Burst ( rounds );
    else if ( phase == "absent" ) rc = Absent ( );
    else if ( phase == "delay"  ) rc = Delay ( );
    else if ( phase == "taken"  ) rc = Taken ( );
    else std::printf ( "usage: p2p_pipedial burst [rounds] | absent | delay | taken [--shm]\n" );
    CleanupP2Pmsg ( );
    WSACleanup ( );
    std::printf ( "RESULT: %s (exit %d)\n", rc == 0 ? "PASS" : rc == 1 ? "FAIL" : "INCONCLUSIVE", rc );
    return rc;
}
