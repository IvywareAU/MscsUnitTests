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
// p2p_cfgrace - the first events of a process, raised on many threads at once
//
// Msgcore reads P2Pmsg.cfg lazily, on the first event that needs it. Up to
// Msgcore 4.1.1 it marked the file as read BEFORE reading it and checked that
// mark without the lock, so an event raised on a second thread during the read
// acted on settings that were not there yet:
//
//   log    no log file was known, so the event went to stderr and never
//          reached the configured log;
//   latch  "ErrToMessageBox: 0" was not seen, so the process briefly believed
//          a modal dialog was allowed - on a hub's pump that is a hang.
//
// The read happens once per process, so each round is a child process: the
// parent runs this executable again, kRounds times for each of the two modes.
// The executable has a folder of its own (CMakeLists.txt) because the file it
// writes, P2Pmsg.cfg, would reconfigure every test beside it.
//
// Exit code: 0 pass, 1 a round failed, 2 setup.

#include "stdafx.h"

#include "Msgexception.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

static const int kThreads = 8;
static const int kRounds  = 25;

static std::string
DirOf ( const char *pszPath )
{
    std::string s ( pszPath );
    size_t n = s.find_last_of ( "/\\" );
    return n == std::string::npos ? std::string ( "." ) : s.substr ( 0, n );
}

// The places a file beside the executable may be looked for
// NOTES: Msgcore joins the folder and the name with a backslash on Linux too
//        (measured on 4.1.1), where that is an ordinary character: it opens
//        ".../cfgrace\\P2Pmsg.cfg", a file in the PARENT folder. Both spellings
//        are written and read there, so this test is about the race alone and
//        holds whether or not that is corrected.
static std::vector<std::string>
Beside ( const std::string& strDir, const char *pszName )
{
    std::vector<std::string> v { strDir + "/" + pszName };
#if !defined(_WIN32)
    v.push_back ( strDir + "\\" + pszName );
#endif
    return v;
}

static void
RemoveBeside ( const std::string& strDir, const char *pszName )
{
    for ( const std::string& s : Beside ( strDir, pszName ) )
      std::remove ( s.c_str ( ) );
}

// Starts kThreads threads, releases them together and waits for them
template <typename Fn> static void
Together ( Fn fn )
{
    std::atomic<int> nReady ( 0 );
    std::vector<std::thread> vThreads;
    for ( int i = 0; i < kThreads; i++ )
      vThreads.emplace_back ( [&nReady, &fn, i]
      {
        nReady.fetch_add ( 1 );
        while ( nReady.load ( ) < kThreads )
          std::this_thread::yield ( );
        fn ( i );
      } );
    for ( auto& t : vThreads )
      t.join ( );
}

static int
ChildLog ( const std::string& strDir )
{
    Together ( [] ( int i )
    {
      wchar_t wsz [ 64 ];
      std::swprintf ( wsz, 64, L"cfgrace probe %d.", i );
      P2Pevent *pEvent = P2Pevent::MakeEvent ( P2Pevent_ERROR );
      if ( !pEvent )
        return;                        // reported below as missing
      pEvent -> Module_  ( _T("p2p_cfgrace") )
             -> Message_ ( wsz )
             -> Display  ( );
      pEvent -> Cancel ( false );      // false: already displayed
    } );

    std::string s;
    for ( const std::string& strLog : Beside ( strDir, "cfgrace.log" ) )
    {
      std::ifstream f ( strLog, std::ios::binary );
      s.append ( std::istreambuf_iterator<char> ( f ), std::istreambuf_iterator<char> ( ) );
    }
    int nMissing = 0;
    for ( int i = 0; i < kThreads; i++ )
      if ( s.find ( "cfgrace probe " + std::to_string ( i ) + "." ) == std::string::npos )
        nMissing++;
    if ( nMissing )
      std::printf ( "  %d of %d events missing from the log\n", nMissing, kThreads );
    return nMissing ? 1 : 0;
}

static int
ChildLatch ( )
{
    // ForceTextOutput returns the setting it replaces, which the file has
    // already made "text only"
    std::atomic<int> nDialog ( 0 );
    Together ( [&nDialog] ( int )
    {
      if ( !P2Pevent::ForceTextOutput ( true ) )
        nDialog.fetch_add ( 1 );
    } );
    if ( nDialog.load ( ) )
      std::printf ( "  %d of %d threads were told a dialog was allowed\n"
                  , nDialog.load ( ), kThreads );
    return nDialog.load ( ) ? 1 : 0;
}

int main ( int argc, char *argv[] )
{
    const std::string strDir = DirOf ( argv[0] );

    if ( argc >= 2 )
      return std::string ( argv[1] ) == "latch" ? ChildLatch ( ) : ChildLog ( strDir );

    std::setvbuf ( stdout, 0, _IONBF, 0 );
    for ( const std::string& strCfg : Beside ( strDir, "P2Pmsg.cfg" ) )
    {
      // Padded with comments to just under the 8191 bytes the library reads,
      // so that reading it takes long enough to be overlapped
      std::ofstream f ( strCfg, std::ios::binary );
      for ( int i = 0; i < 200; i++ )
        f << "# padding padding padding padding\n";
      f << "ErrToMessageBox: 0\nLogFile: cfgrace.log\n";
      if ( !f.flush ( ) )
      {
        std::printf ( "SETUP: could not write %s\n", strCfg.c_str ( ) );
        return 2;
      }
    }

    int nFailed = 0;
    for ( const char *pszMode : { "log", "latch" } )
    {
      int nBad = 0;
      for ( int i = 0; i < kRounds; i++ )
      {
        RemoveBeside ( strDir, "cfgrace.log" );
#if defined(_WIN32)
        // cmd.exe strips the outer pair of quotes
        std::string strCmd = "\"\"" + std::string ( argv[0] ) + "\" " + pszMode + "\"";
#else
        std::string strCmd = "\"" + std::string ( argv[0] ) + "\" " + pszMode;
#endif
        if ( std::system ( strCmd.c_str ( ) ) != 0 )
          nBad++;
      }
      std::printf ( "%s: %d of %d rounds failed\n", pszMode, nBad, kRounds );
      nFailed += nBad;
    }
    RemoveBeside ( strDir, "cfgrace.log" );
    RemoveBeside ( strDir, "P2Pmsg.cfg" );
    std::printf ( nFailed ? "RESULT: FAIL\n" : "RESULT: PASS\n" );
    return nFailed ? 1 : 0;
}
