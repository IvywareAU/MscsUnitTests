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
// p2p_capipipe.cpp -- a named pipe between two PROCESSES through the flat C API alone.
//
// Until Targetcore 4.1.0 Targetcore_c.h could make TCP connections only, though the
// DLL has always contained the pipe transport. This is the promise the NuGet page
// makes of it: nothing below touches a C++ class of the library.
//
//   phase 1 EXCHANGE  the child process dials with authentication ON at both ends
//                     (its own key, each side's key in the other's allow-list) and
//                     gets an answer to what it sent, with the bytes intact
//   phase 2 STRANGER  the control: a child whose key nobody listed gets no answer
//                     and nothing of its reaches the sink. Without it, phase 1 would
//                     read the same on a pipe that authenticates nobody
//   phase 3 ACCESS    (Windows) p2peerconpipe_set_sddl reaches the pipe that is
//                     created: its access list, read back off an open handle, is the
//                     one asked for; without the call it is the default one; and the
//                     service opens the pipe again after a client under both
//
// Run without arguments it is the server and starts itself as each child. File and
// pipe names carry the pid, so parallel runs cannot meet.
//
// Verdict = process EXIT CODE: 0 PASS | 1 FAIL | 3 INCONCLUSIVE (setup)
//
#include "stdafx.h"
#include "Targetcore_c.h"

#ifdef _WIN32
#  include <aclapi.h>
#  include <sddl.h>
#  pragma comment(lib, "advapi32.lib")
#else
#  include <spawn.h>
#  include <sys/wait.h>
#  include <signal.h>
#  include <unistd.h>
extern char **environ;
#endif

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

static const char kServer[]   = "CapiPipe.Server";
static const char kClient[]   = "CapiPipe.Client";
static const int  kPayload    = 3000;

static std::vector<unsigned char> Bytes ( unsigned char seed )
{
    std::vector<unsigned char> v ( kPayload );
    for ( int i = 0; i < kPayload; ++i ) v[i] = (unsigned char)( seed + i * 7 );
    return v;
}

// ---- provisioning ----------------------------------------------------------
static bool Provision ( const char *addr, const std::string &key )
{
    P2PeerHubHandle h = p2peerhub_create_u8 ( addr );
    char fp[64] = {}; int created = 0;
    const int r = p2peerhub_provision_auth ( h, key.c_str ( ), fp, sizeof fp, &created );
    p2peerhub_destroy ( h );
    return r == 0;
}
//  One allow-list line is "<address> <public key in hex>"; the key is the first line
//  of the .pub file that is not a comment
static bool Allow ( const std::string &list, const char *addr, const std::string &key )
{
    FILE *f = std::fopen ( ( key + ".pub" ).c_str ( ), "r" );
    if ( !f ) return false;
    char line[1024]; std::string hex;
    while ( hex.empty ( ) && std::fgets ( line, sizeof line, f ) )
        if ( line[0] != '#' && line[0] != '\n' && line[0] != '\r' ) hex = line;
    std::fclose ( f );
    if ( hex.empty ( ) || !( f = std::fopen ( list.c_str ( ), "w" ) ) ) return false;
    std::fprintf ( f, "%s %s", addr, hex.c_str ( ) );
    std::fclose ( f );
    return true;
}
static bool Arm ( P2PeerHubHandle h, const std::string &key, const std::string &allow )
{
    p2peerhub_require_revocation ( h, 0 );
    if ( p2peerhub_set_identity ( h, key.c_str ( ), 0 ) || p2peerhub_set_allow_list ( h, allow.c_str ( ) ) ) return false;
    const int a = p2peerhub_auth_arm ( h );
    if ( a ) std::printf ( "  arm: %s\n", p2peerhub_auth_arm_text ( a ) );
    return a == 0 && p2peerhub_is_auth_required ( h ) == 1;
}
static std::map<P2PeerHubHandle, HANDLE> g_threads;
static bool Spawn ( P2PeerHubHandle h )
{
    void *t = p2peerhub_spawn_hub ( h );
    if ( t ) g_threads[h] = (HANDLE)t;
    return t != nullptr;
}
//  Waits for the hub's thread as well. Without that the process can exit while the
//  thread is still leaving OpenSSL, which ThreadSanitizer reports now and then
static void Destroy ( P2PeerHubHandle h )
{
    p2peerhub_destroy ( h );
    const auto it = g_threads.find ( h );
    if ( it == g_threads.end ( ) ) return;
    WaitForSingleObject ( it->second, 10000 );
    CloseHandle ( it->second );
    g_threads.erase ( it );
}
static bool Post ( P2PeerHubHandle h, const char *from, const char *to, const char *id, unsigned char seed )
{
    std::vector<unsigned char> v = Bytes ( seed );
    return p2peerhub_post_msg ( h, p2peermsg_create_full_u8 ( from, to, id, v.data ( ), (uint32_t)v.size ( ) ) ) == nullptr;
}

// ---- server sink -----------------------------------------------------------
struct Server { P2PeerHubHandle hub; std::atomic<int> good { 0 }, bad { 0 }; };
static int ServerSink ( void *ctx, const char *src, const char *, const char *id, const void *data, int64_t size )
{
    Server *s = (Server *)ctx;
    std::vector<unsigned char> want = Bytes ( 1 );
    if ( std::strcmp ( src, kClient ) || std::strcmp ( id, "Ask" ) || size != kPayload ||
         std::memcmp ( data, want.data ( ), want.size ( ) ) ) { s->bad++; return 1; }
    s->good++;
    Post ( s->hub, kServer, kClient, "Answer", 2 );
    return 1;
}

// ---- client process --------------------------------------------------------
static int ClientSink ( void *ctx, const char *src, const char *, const char *id, const void *data, int64_t size )
{
    std::vector<unsigned char> want = Bytes ( 2 );
    const bool ok = !std::strcmp ( src, kServer ) && !std::strcmp ( id, "Answer" ) && size == kPayload &&
                    !std::memcmp ( data, want.data ( ), want.size ( ) );
    ( (std::atomic<int> *)ctx )->store ( ok ? 1 : 2 );
    return 1;
}
static int ClientMain ( const char *pipe, const char *key, const char *allow, int ms )
{
    if ( !targetcore_startup ( 8 ) ) return 4;
    std::atomic<int> answer { 0 };
    P2PeerHubHandle h = p2peerhub_create_u8 ( kClient );
    p2peerhub_set_sink_u8 ( h, ClientSink, &answer );
    if ( !Arm ( h, key, allow ) || !Spawn ( h ) ) return 4;
    if ( !p2peerhub_post_con ( h, p2peerconpipe_client_factory_u8 ( kServer, pipe ), 0 ) ) return 4;
    //  A message posted before the login is through has nowhere to go, so ask again
    for ( int t = 0; t < ms && !answer.load ( ); t += 100 )
    {
        if ( t % 500 == 0 ) Post ( h, kClient, kServer, "Ask", 1 );
        Sleep ( 100 );
    }
    Destroy ( h );
    targetcore_cleanup ( );
    return answer.load ( ) == 1 ? 0 : answer.load ( ) == 2 ? 1 : 3;
}

static int RunChild ( const std::string &pipe, const std::string &key, const std::string &allow, int ms )
{
    const std::string sms = std::to_string ( ms );
    std::fflush ( stdout );
#ifdef _WIN32
    char exe[MAX_PATH]; GetModuleFileNameA ( nullptr, exe, MAX_PATH );
    std::string cmd = std::string ( "\"" ) + exe + "\" --client " + pipe + " \"" + key + "\" \"" + allow + "\" " + sms;
    std::vector<char> buf ( cmd.begin ( ), cmd.end ( ) ); buf.push_back ( 0 );
    STARTUPINFOA si {}; si.cb = sizeof si; PROCESS_INFORMATION pi {};
    if ( !CreateProcessA ( nullptr, buf.data ( ), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi ) ) return -1;
    CloseHandle ( pi.hThread );
    DWORD code = 98;
    if ( WaitForSingleObject ( pi.hProcess, ms + 20000 ) != WAIT_OBJECT_0 ) TerminateProcess ( pi.hProcess, 98 );
    else GetExitCodeProcess ( pi.hProcess, &code );
    CloseHandle ( pi.hProcess );
    return (int)code;
#else
    char *argv[] = { (char *)"p2p_capipipe", (char *)"--client", (char *)pipe.c_str ( ), (char *)key.c_str ( ),
                     (char *)allow.c_str ( ), (char *)sms.c_str ( ), nullptr };
    pid_t pid = 0;
    if ( posix_spawn ( &pid, "/proc/self/exe", nullptr, nullptr, argv, environ ) ) return -1;
    for ( int t = 0; t < ms + 20000; t += 50 )
    {
        int st = 0;
        if ( waitpid ( pid, &st, WNOHANG ) == pid ) return WIFEXITED ( st ) ? WEXITSTATUS ( st ) : 128 + WTERMSIG ( st );
        Sleep ( 50 );
    }
    kill ( pid, SIGKILL ); waitpid ( pid, nullptr, 0 );
    return 98;
#endif
}

// ---- phase 3 ---------------------------------------------------------------
#ifdef _WIN32
static HANDLE RawOpen ( const std::string &pipe )
{
    for ( int i = 0; i < 100; ++i )           // the hub creates it on its own thread
    {
        HANDLE h = CreateFileA ( pipe.c_str ( ), GENERIC_READ | GENERIC_WRITE | READ_CONTROL, 0, nullptr, OPEN_EXISTING, 0, nullptr );
        if ( h != INVALID_HANDLE_VALUE ) return h;
        Sleep ( 20 );
    }
    return INVALID_HANDLE_VALUE;
}
static std::string AccessOf ( HANDLE h )
{
    PSECURITY_DESCRIPTOR sd = nullptr; LPSTR s = nullptr; std::string r;
    if ( GetSecurityInfo ( h, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, nullptr, nullptr, &sd ) == ERROR_SUCCESS &&
         ConvertSecurityDescriptorToStringSecurityDescriptorA ( sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &s, nullptr ) ) r = s;
    if ( s ) LocalFree ( s );
    if ( sd ) LocalFree ( sd );
    return r;
}
static int Access ( const std::string &pipe )
{
    int rc = 0;
    for ( int custom = 0; custom < 2; ++custom )
    {
        const std::string name = pipe + ( custom ? "_sddl" : "_default" );
        P2PeerHubHandle h = p2peerhub_create_u8 ( "CapiPipe.Access" );
        p2peerhub_require_auth ( h, 0 );
        if ( !Spawn ( h ) ) return 3;
        P2PeerConPipeHandle c = p2peerconpipe_service_factory_u8 ( "CapiPipe.*", name.c_str ( ) );
        if ( custom && p2peerconpipe_set_sddl_u8 ( c, "D:P(A;;FA;;;SY)(A;;FA;;;OW)(A;;GRGW;;;IU)" ) != 1 ) rc = 1;
        if ( !p2peerhub_post_con ( h, c, 0 ) ) return 3;
        HANDLE a = RawOpen ( name ), b = RawOpen ( name );
        const std::string s = a == INVALID_HANDLE_VALUE ? "" : AccessOf ( a );
        const bool iu = s.find ( ";;;IU)" ) != std::string::npos, ba = s.find ( ";;;BA)" ) != std::string::npos;
        const bool ok = b != INVALID_HANDLE_VALUE && iu == ( custom == 1 ) && ba == ( custom == 0 );
        std::printf ( "phase 3: %s -> %s, second client %s: %s\n", custom ? "set_sddl" : "default ", s.c_str ( ),
                      b != INVALID_HANDLE_VALUE ? "served" : "NOT SERVED", ok ? "ok" : "FAIL" );
        if ( !ok ) rc = 1;
        if ( a != INVALID_HANDLE_VALUE ) CloseHandle ( a );
        if ( b != INVALID_HANDLE_VALUE ) CloseHandle ( b );
        Destroy ( h );
    }
    return rc;
}
#endif

int main ( int argc, char *argv[] )
{
    if ( argc == 6 && !std::strcmp ( argv[1], "--client" ) )
        return ClientMain ( argv[2], argv[3], argv[4], std::atoi ( argv[5] ) );

    if ( !targetcore_startup ( 16 ) ) return 3;
    const std::string id   = "capipipe_" + std::to_string ( (unsigned long)GetCurrentProcessId ( ) );
    const std::string pipe = "\\\\.\\pipe\\" + id;
    const std::string kS = id + "_s.key", kC = id + "_c.key", kX = id + "_x.key", aS = id + "_s.allow", aC = id + "_c.allow";
    int rc = 0;
    if ( !Provision ( kServer, kS ) || !Provision ( kClient, kC ) || !Provision ( kClient, kX ) ||
         !Allow ( aS, kClient, kC ) || !Allow ( aC, kServer, kS ) )
    { std::printf ( "SETUP: keys\n" ); rc = 3; }

    Server s; s.hub = p2peerhub_create_u8 ( kServer );
    p2peerhub_set_sink_u8 ( s.hub, ServerSink, &s );
    if ( !rc && ( !Arm ( s.hub, kS, aS ) || !Spawn ( s.hub ) ||
                  !p2peerhub_post_con ( s.hub, p2peerconpipe_service_factory_u8 ( "CapiPipe.*", pipe.c_str ( ) ), 0 ) ) )
    { std::printf ( "SETUP: server hub\n" ); rc = 3; }

    if ( !rc )
    {
        const int code = RunChild ( pipe, kC, aC, 15000 );
        std::printf ( "phase 1: child exit %d, server got %d good and %d bad\n", code, s.good.load ( ), s.bad.load ( ) );
        if ( code || !s.good.load ( ) || s.bad.load ( ) ) rc = 1;
    }
    if ( !rc )
    {
        const int before = s.good.load ( ) + s.bad.load ( );
        const int code   = RunChild ( pipe, kX, aC, 4000 );
        const int got    = s.good.load ( ) + s.bad.load ( ) - before;
        std::printf ( "phase 2: a stranger's child exit %d (3 = no answer), server got %d\n", code, got );
        if ( code != 3 || got ) rc = 1;
    }
    Destroy ( s.hub );
#ifdef _WIN32
    if ( !rc ) rc = Access ( pipe );
#endif
    for ( const std::string &f : { kS, kC, kX, kS + ".pub", kC + ".pub", kX + ".pub", aS, aC } ) std::remove ( f.c_str ( ) );
    targetcore_cleanup ( );
    std::printf ( "RESULT: %s (exit %d)\n", rc == 0 ? "PASS" : rc == 1 ? "FAIL" : "INCONCLUSIVE", rc );
    return rc;
}
