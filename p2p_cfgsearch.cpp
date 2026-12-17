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
// p2p_cfgsearch - where P2Pmsg.cfg is looked for, as the Readme promises it
//
//   beside     beside the host executable
//   env        P2PMSG_CONFIG names a file, and beats the one beside the program
//   nonascii   beside an executable whose folder name is not ASCII (Linux)
//   library    beside Msgcore's own shared library, when there is none beside
//              the executable - the case of a JVM host (Linux; on Windows the
//              DLL's folder is the one case this test cannot set up without
//              writing a P2Pmsg.cfg where every other test would read it)
//
// All of these failed on Linux up to Msgcore 4.1.2: the folder and the name
// were joined with a backslash, the library's folder and the variable were not
// consulted, and the folder name was taken as Latin-1.
//
// The search runs once per process, so each case is a child process. It is told
// which file it should have read, and must also find its event in the log that
// file names, in that file's folder.
//
// Exit code: 0 pass, 1 a case failed, 2 setup.

#include "stdafx.h"

#include "Msgexception.h"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

namespace fs = std::filesystem;

static const char *const kCfg = "P2Pmsg.cfg";
static const char *const kLog = "cfgsearch.log";

static std::string
Narrow ( LPCWSTR lpsz )
{
    char sz [ 4096 ] = { 0 };
    ::WideCharToMultiByte ( CP_UTF8, 0, lpsz, -1, sz, (int)sizeof(sz), 0, 0 );
    return sz;
}

static int
Child ( const std::string& strWant )
{
    const std::string strGot = Narrow ( P2Pevent::ConfigFilePath ( ) );
    std::error_code ec;
    if ( strGot.empty ( ) || !fs::equivalent ( strGot, strWant, ec ) )
    {
      std::printf ( "  read '%s'\n  not  '%s'\n", strGot.c_str ( ), strWant.c_str ( ) );
      return 1;
    }

    P2Pevent *pEvent = P2Pevent::MakeEvent ( P2Pevent_ERROR );
    if ( !pEvent )
      return 1;
    pEvent -> Module_  ( _T("p2p_cfgsearch") )
           -> Message_ ( L"cfgsearch probe" )
           -> Display  ( );
    pEvent -> Cancel ( false );        // false: already displayed

    std::ifstream f ( fs::path ( strWant ).parent_path ( ) / kLog, std::ios::binary );
    std::string s ( ( std::istreambuf_iterator<char> ( f ) ), std::istreambuf_iterator<char> ( ) );
    if ( s.find ( "cfgsearch probe" ) == std::string::npos )
    {
      std::printf ( "  the event is not in %s beside that file\n", kLog );
      return 1;
    }
    return 0;
}

static fs::path
WriteCfg ( const fs::path& dir )
{
    fs::create_directories ( dir );
    std::ofstream f ( dir / kCfg, std::ios::binary );
    f << "ErrToMessageBox: 0\nLogFile: " << kLog << "\n";
    return dir / kCfg;
}

static int
Run ( const char *pszCase, const std::string& strEnv, const fs::path& exe, const fs::path& want )
{
#if defined(_WIN32)
    // cmd.exe strips the outer pair of quotes
    std::string strCmd = "\"" + strEnv + "\"" + exe.string ( ) + "\" child \"" + want.string ( ) + "\"\"";
#else
    std::string strCmd = strEnv + "\"" + exe.string ( ) + "\" child \"" + want.string ( ) + "\"";
#endif
    const bool bOk = ( std::system ( strCmd.c_str ( ) ) == 0 );
    std::printf ( "%s  %s\n", bOk ? "ok  " : "FAIL", pszCase );
    return bOk ? 0 : 1;
}

int main ( int argc, char *argv[] )
{
    std::setvbuf ( stdout, 0, _IONBF, 0 );
    if ( argc >= 3 )
      return Child ( argv[2] );

    int nFailed = 0;
    try
    {
      const fs::path exe  = fs::absolute ( argv[0] );
      const fs::path home = exe.parent_path ( );
      const fs::path work = home / "cases";
      fs::remove_all ( work );

      const fs::path cfg = WriteCfg ( home );
      nFailed += Run ( "beside", "", exe, cfg );

      const fs::path named = WriteCfg ( work / "named" );
#if defined(_WIN32)
      nFailed += Run ( "env", "set \"P2PMSG_CONFIG=" + named.string ( ) + "\"&& ", exe, named );
#else
      nFailed += Run ( "env", "P2PMSG_CONFIG=\"" + named.string ( ) + "\" ", exe, named );
#endif
      fs::remove ( cfg );
      fs::remove ( home / kLog );

#if !defined(_WIN32)
      const fs::path odd = WriteCfg ( work / "caf\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC" );
      fs::copy_file ( exe, odd.parent_path ( ) / "probe" );
      nFailed += Run ( "nonascii", "", odd.parent_path ( ) / "probe", odd );

      const fs::path beside = WriteCfg ( work / "lib" );
      const fs::path lib = MSGCORE_LIBRARY;
      fs::copy_file ( lib, beside.parent_path ( ) / lib.filename ( ) );
      nFailed += Run ( "library", "LD_LIBRARY_PATH=\"" + beside.parent_path ( ).string ( )
                                  + ":$LD_LIBRARY_PATH\" ", exe, beside );
#endif
      fs::remove_all ( work );
    }
    catch ( const std::exception& e )
    {
      std::printf ( "SETUP: %s\n", e.what ( ) );
      return 2;
    }
    std::printf ( nFailed ? "RESULT: FAIL\n" : "RESULT: PASS\n" );
    return nFailed ? 1 : 0;
}
