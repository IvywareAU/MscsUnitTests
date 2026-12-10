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
// p2p_debughub_common.h - the adapter side of debug-hub-v0, for the two
// p2p_debughub tests. TargetcoreTools/docs/debug-hub-v0.md is the contract;
// this is a minimal in-process reader of it: a TargetcoreTools.Debugger hub
// that sends the requests and parses the TAB/LF records that come back.
//
#pragma once

#include "P2Pwin32.h"
#include "P2PeerHub.h"
#include "P2PeerConWsa.h"
#include "P2PeerMsg.h"
#include "Msgexception.h"
#include "P2PIdentityStore.h"
#include "P2PAuthLogin.h"

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <string>
#include <vector>

namespace dbgtest
{
    static const P2PaddrSTR kAdapterAddr = L"TargetcoreTools.Debugger";

    typedef std::vector<std::string> Record;

    inline std::string N ( const wchar_t *p )
    {
        if ( !p ) return std::string ( );
        int n = WideCharToMultiByte ( CP_UTF8, 0, p, -1, 0, 0, 0, 0 );
        std::string s ( n > 1 ? n - 1 : 0, '\0' );
        if ( n > 1 ) WideCharToMultiByte ( CP_UTF8, 0, p, -1, &s[0], n, 0, 0 );
        return s;
    }

    //  Record grammar (spec §2): records split on LF, fields on TAB, then
    //  \\ \t \n \r and "any other \x is x"
    inline std::string Unesc ( const std::string& s )
    {
        std::string o;
        for ( size_t i = 0; i < s.size ( ); ++i )
        {
            if ( s[i] != '\\' || i + 1 == s.size ( ) ) { o += s[i]; continue; }
            const char c = s[++i];
            o += c == 't' ? '\t' : c == 'n' ? '\n' : c == 'r' ? '\r' : c;
        }
        return o;
    }
    inline std::vector<Record> Parse ( const std::string& sPayload )
    {
        std::vector<Record> v;
        size_t a = 0;
        while ( a < sPayload.size ( ) )
        {
            size_t b = sPayload.find ( '\n', a );
            if ( b == std::string::npos ) b = sPayload.size ( );
            Record r;
            size_t x = a;
            for ( ;; )
            {
                size_t t = sPayload.find ( '\t', x );
                if ( t == std::string::npos || t > b ) t = b;
                r.push_back ( Unesc ( sPayload.substr ( x, t - x ) ) );
                if ( t == b ) break;
                x = t + 1;
            }
            v.push_back ( r );
            a = b + 1;
        }
        return v;
    }

    //  The adapter hub
    class Adapter : public P2PeerHub
    {
    public:
        Adapter ( ) : P2PeerHub ( kAdapterAddr ) {}
        virtual ~Adapter ( ) { CloseHub ( ); }

        bool WaitLogin ( DWORD ms )
        {
            std::unique_lock<std::mutex> l ( m_mx );
            return m_cv.wait_for ( l, std::chrono::milliseconds ( ms ), [&] { return m_bLogin; } );
        }
        bool WaitClosed ( DWORD ms )
        {
            std::unique_lock<std::mutex> l ( m_mx );
            return m_cv.wait_for ( l, std::chrono::milliseconds ( ms ), [&] { return m_bClosed; } );
        }

        //  Sends a request and collects the reply's records (every part,
        //  "re"/"more"/"end" removed). False on a timeout or a malformed reply
        bool Request ( const std::wstring& sNode, const wchar_t *pszId, const std::string& sPayload
                     , std::vector<Record>& vOut, DWORD ms = 10000 )
        {
            {
                std::lock_guard<std::mutex> l ( m_mx );
                m_vReply.clear ( );
                m_bReplyEnd = false;
            }
            PostP2PeerMsg ( new P2PeerMsg ( kAdapterAddr, sNode.c_str ( ), pszId
                                          , sPayload.data ( ), (P2Psize_t)sPayload.size ( ) ) );
            std::unique_lock<std::mutex> l ( m_mx );
            if ( !m_cv.wait_for ( l, std::chrono::milliseconds ( ms ), [&] { return m_bReplyEnd; } ) )
                return false;
            vOut.clear ( );
            int nPart = 0;
            for ( const std::string& sPart : m_vReply )
            {
                std::vector<Record> v = Parse ( sPart );
                if ( v.empty ( ) || v[0].size ( ) < 3 || v[0][0] != "re" || v[0][1] != N ( pszId ) ||
                     std::stoi ( v[0][2] ) != ++nPart )
                    return false;
                const std::string sLast = v.back ( ).empty ( ) ? "" : v.back ( )[0];
                if ( sLast != "more" && sLast != "end" )
                    return false;
                for ( size_t i = 1; i + 1 < v.size ( ); ++i )
                    vOut.push_back ( v[i] );
            }
            return true;
        }

        //  Traffic records received so far (taken: the store is emptied)
        std::vector<Record> TakeTraffic ( )
        {
            std::lock_guard<std::mutex> l ( m_mx );
            std::vector<Record> v;
            v.swap ( m_vTraffic );
            return v;
        }
        //  v1: stop records received so far (taken)
        std::vector<Record> TakeStops ( )
        {
            std::lock_guard<std::mutex> l ( m_mx );
            std::vector<Record> v;
            v.swap ( m_vStops );
            return v;
        }
        //  v1: waits for at least one stop record; takes them all
        bool WaitStops ( std::vector<Record>& vOut, DWORD ms )
        {
            std::unique_lock<std::mutex> l ( m_mx );
            if ( !m_cv.wait_for ( l, std::chrono::milliseconds ( ms ), [&] { return !m_vStops.empty ( ); } ) )
                return false;
            vOut.clear ( );
            vOut.swap ( m_vStops );
            return true;
        }
        size_t TrafficMessages ( )
        {
            std::lock_guard<std::mutex> l ( m_mx );
            return m_nTrafficMsgs;
        }
        size_t MaxPayload ( )
        {
            std::lock_guard<std::mutex> l ( m_mx );
            return m_nMaxPayload;
        }

    protected:
        virtual msgRESULT On_P2PeerMsg ( P2PaddrSTR strP2Paddr, UINT nCode, P2Pmsg_t nMsg
                                       , P2PeerMsg *pMsg, void *pvExtra
                                       , P2P_MSGHANDLERINFO *pHandlerInfo ) override
        {
            if ( pMsg )
            {
                const std::wstring sId = pMsg->c_name ( ) ? pMsg->c_name ( ) : L"";
                if ( sId == L"DbgReply" || sId == L"DbgTraffic" || sId == L"DbgStop" )
                {
                    std::string sBody;
                    const size_t n = pMsg->DataSize ( );
                    if ( n && pMsg->Data ( ) )
                        sBody.assign ( pMsg->Data ( ), n );
                    std::lock_guard<std::mutex> l ( m_mx );
                    if ( n > m_nMaxPayload ) m_nMaxPayload = n;
                    if ( sId == L"DbgReply" )
                    {
                        m_vReply.push_back ( sBody );
                        std::vector<Record> v = Parse ( sBody );
                        if ( !v.empty ( ) && !v.back ( ).empty ( ) && v.back ( )[0] == "end" )
                            m_bReplyEnd = true;
                    }
                    else if ( sId == L"DbgStop" )
                    {
                        for ( Record& r : Parse ( sBody ) )
                            if ( !r.empty ( ) && !r[0].empty ( ) )
                                m_vStops.push_back ( std::move ( r ) );
                    }
                    else
                    {
                        ++m_nTrafficMsgs;
                        for ( Record& r : Parse ( sBody ) )
                            m_vTraffic.push_back ( std::move ( r ) );
                    }
                    m_cv.notify_all ( );
                    return msgHANDLED;
                }
            }
            return P2PeerHub::On_P2PeerMsg ( strP2Paddr, nCode, nMsg, pMsg, pvExtra, pHandlerInfo );
        }
        virtual conRESULT On_ConLoginAck ( P2PeerCon *pCon, P2PaddrSTR a, P2PaddrSTR b
                                         , const void *pv, P2Psize_t n ) override
        {
            conRESULT r = P2PeerHub::On_ConLoginAck ( pCon, a, b, pv, n );
            std::lock_guard<std::mutex> l ( m_mx );
            m_bLogin = true;
            m_cv.notify_all ( );
            return r;
        }
        virtual conRESULT On_ConClose ( P2PeerCon *pCon ) override
        {
            {
                std::lock_guard<std::mutex> l ( m_mx );
                m_bClosed = true;
                m_cv.notify_all ( );
            }
            if ( pCon ) pCon->m_uAutoRestart = 0;      // do not reconnect after DbgBye
            return P2PeerHub::On_ConClose ( pCon );
        }

    private:
        std::mutex               m_mx;
        std::condition_variable  m_cv;
        bool                     m_bLogin    = false;
        bool                     m_bClosed   = false;
        bool                     m_bReplyEnd = false;
        std::vector<std::string> m_vReply;
        std::vector<Record>      m_vTraffic;
        std::vector<Record>      m_vStops;
        size_t                   m_nTrafficMsgs = 0;
        size_t                   m_nMaxPayload  = 0;
    };

    inline bool MakeIdentity ( const std::string& sPath, unsigned char *pPubOut )
    {
        p2pcng::EcdsaP256 oKey;
        if ( !oKey.Generate ( ) ) return false;
        if ( p2pcng::SaveIdentity ( sPath.c_str ( ), oKey ) != p2pcng::IdOk ) return false;
        return oKey.ExportPublic ( pPubOut );
    }

    //  "<exe stem>.Debug", the debug hub's default address (spec §1)
    inline std::wstring DefaultDebugAddr ( )
    {
        wchar_t sz[MAX_PATH] = { 0 };
        GetModuleFileNameW ( NULL, sz, MAX_PATH );
        std::wstring s = sz;
        s = s.substr ( s.find_last_of ( L"\\/" ) + 1 );
        const size_t n = s.rfind ( L'.' );
        if ( n != std::wstring::npos ) s.resize ( n );
        return s + L".Debug";
    }

    //  A fresh folder under %TEMP% for the debug hub's key and allow-list
    inline std::string MakeSecDir ( const char *pszTest )
    {
        char szTmp[MAX_PATH];
        GetTempPathA ( MAX_PATH, szTmp );
        std::string s = szTmp;
        s += pszTest;
        s += "_" + std::to_string ( GetCurrentProcessId ( ) );
        CreateDirectoryA ( s.c_str ( ), NULL );
        return s;
    }
    inline void RemoveSecDir ( const std::string& s )
    {
        const char *k[] = { "debug.key", "debug.key.pub", "allow.txt", "adapter.key", "adapter.allow"
                          , "other.key" };
        for ( const char *f : k )
            DeleteFileA ( ( s + "\\" + f ).c_str ( ) );
        RemoveDirectoryA ( s.c_str ( ) );
    }

    //  Can anything be reached on 127.0.0.1:port? A plain socket, no Targetcore
    inline bool TcpConnects ( short nPort )
    {
        SOCKET s = socket ( AF_INET, SOCK_STREAM, IPPROTO_TCP );
        if ( s == INVALID_SOCKET ) return false;
        sockaddr_in a = { };
        a.sin_family      = AF_INET;
        a.sin_port        = htons ( (u_short)nPort );
        a.sin_addr.s_addr = htonl ( INADDR_LOOPBACK );
        const bool b = connect ( s, (sockaddr*)&a, sizeof(a) ) == 0;
        closesocket ( s );
        return b;
    }
}
