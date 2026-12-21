/* The Snap7 side of integration/snap7_compat.py: Snap7's client run against
   any server, Snap7's server and Snap7's partner. "OK" means the call succeeded and the bytes read back are the
   ones written. */
#include "snap7.h"
#include <cstdio>
#include <cstring>
#include <ctime>
typedef void (*report_fn)(const char *op, const char *result);
static char buf[256];
static S7Object cli;
static const char *st(int e) {
    if (e == 0) return "OK";
    char t[160]; Cli_ErrorText(e, t, sizeof t);
    snprintf(buf, sizeof buf, "FAIL 0x%08x %s", e, t); return buf;
}
#define R(op, expr) do { int _e = (expr); report(op, st(_e)); } while (0)
#define RV(op, e, ok) do { int _e = (e); report(op, _e == 0 ? ((ok) ? "OK" : "OK but data differs") : st(_e)); } while (0)

static void make_block(unsigned char *b) { /* 36-byte compact header, 16 bytes MC7, 56-byte footer: 108 bytes */
    memset(b, 0, 108); b[0] = 0x70; b[1] = 0x70; b[2] = 1; b[3] = 1; b[4] = 5; b[5] = 0x0A; b[7] = 1;
    b[11] = 108; b[35] = 16; for (int i = 0; i < 16; i++) b[36 + i] = (unsigned char)(0xA0 + i); b[36 + 16 + 44] = 0x11;
}
extern "C" void snap7_client_suite(uint16_t port, report_fn report) {
    cli = Cli_Create();
    uint16_t p = port; Cli_SetParam(cli, p_u16_RemotePort, &p);
    R("Cli_ConnectTo", Cli_ConnectTo(cli, "127.0.0.1", 0, 2));
    int connected = 0; Cli_GetConnected(cli, &connected);
    if (!connected) { Cli_Destroy(&cli); return; }
    int pdu = 0, req = 0; Cli_GetPduLength(cli, &req, &pdu);
    snprintf(buf, sizeof buf, "OK (%d)", pdu); report("Cli_GetPduLength", buf);
    static unsigned char w[2000], r[2000];
    for (int i = 0; i < 2000; i++) w[i] = (unsigned char)(i * 7 + 3);
    int e;
    e = Cli_DBWrite(cli, 1, 10, 16, w); if (!e) e = Cli_DBRead(cli, 1, 10, 16, r); RV("Cli_DBWrite+DBRead", e, !memcmp(w, r, 16));
    e = Cli_DBWrite(cli, 1, 1000, 1000, w); if (!e) e = Cli_DBRead(cli, 1, 1000, 1000, r); RV("DB read/write 1000 B (PDU split)", e, !memcmp(w, r, 1000));
    e = Cli_EBWrite(cli, 0, 8, w); if (!e) e = Cli_EBRead(cli, 0, 8, r); RV("Cli_EBWrite+EBRead", e, !memcmp(w, r, 8));
    e = Cli_ABWrite(cli, 0, 8, w); if (!e) e = Cli_ABRead(cli, 0, 8, r); RV("Cli_ABWrite+ABRead", e, !memcmp(w, r, 8));
    e = Cli_MBWrite(cli, 4, 8, w); if (!e) e = Cli_MBRead(cli, 4, 8, r); RV("Cli_MBWrite+MBRead", e, !memcmp(w, r, 8));
    e = Cli_TMWrite(cli, 2, 3, w); if (!e) e = Cli_TMRead(cli, 2, 3, r); RV("Cli_TMWrite+TMRead", e, !memcmp(w, r, 6));
    e = Cli_CTWrite(cli, 2, 3, w); if (!e) e = Cli_CTRead(cli, 2, 3, r); RV("Cli_CTWrite+CTRead", e, !memcmp(w, r, 6));
    unsigned char one = 1, bit = 0;
    e = Cli_WriteArea(cli, S7AreaDB, 2, 3 * 8 + 5, 1, S7WLBit, &one);
    if (!e) e = Cli_ReadArea(cli, S7AreaDB, 2, 3 * 8 + 5, 1, S7WLBit, &bit);
    if (!e) e = Cli_DBRead(cli, 2, 3, 1, r);
    RV("Cli_Write/ReadArea bit DB2.DBX3.5", e, bit == 1 && r[0] == 0x20);
    e = Cli_WriteArea(cli, S7AreaDB, 2, 8, 2, S7WLWord, w); if (!e) e = Cli_ReadArea(cli, S7AreaDB, 2, 8, 2, S7WLWord, r);
    RV("Cli_Write/ReadArea WORD", e, !memcmp(w, r, 4));
    unsigned char m1[4], m2[6], m3[4];
    TS7DataItem it[3] = {{S7AreaDB, S7WLByte, 0, 1, 10, 4, m1}, {S7AreaMK, S7WLByte, 0, 0, 4, 6, m2}, {S7AreaTM, S7WLTimer, 0, 0, 2, 2, m3}};
    e = Cli_ReadMultiVars(cli, it, 3);
    RV("Cli_ReadMultiVars (DB, MK, TM)", e ? e : (it[0].Result | it[1].Result | it[2].Result), !memcmp(m1, w, 4) && !memcmp(m2, w, 6) && !memcmp(m3, w, 4));
    unsigned char x1[2] = {0xAA, 0xBB}, x2[2] = {0xCC, 0xDD};
    TS7DataItem wi[2] = {{S7AreaDB, S7WLByte, 0, 2, 20, 2, x1}, {S7AreaMK, S7WLByte, 0, 0, 40, 2, x2}};
    e = Cli_WriteMultiVars(cli, wi, 2); if (!e) e = wi[0].Result | wi[1].Result;
    if (!e) e = Cli_DBRead(cli, 2, 20, 2, r); if (!e) e = Cli_MBRead(cli, 40, 2, r + 2);
    RV("Cli_WriteMultiVars (DB, MK)", e, r[0] == 0xAA && r[1] == 0xBB && r[2] == 0xCC && r[3] == 0xDD);
    e = Cli_AsDBRead(cli, 1, 10, 16, r); if (!e) e = Cli_WaitAsCompletion(cli, 3000); RV("Cli_AsDBRead+WaitAsCompletion", e, !memcmp(w, r, 16));
    int sz = sizeof r; e = Cli_DBGet(cli, 2, r, &sz);
    snprintf(buf, sizeof buf, "OK (%d bytes)", sz); report("Cli_DBGet", e ? st(e) : buf);
    e = Cli_DBFill(cli, 2, 0x5A); if (!e) e = Cli_DBRead(cli, 2, 63, 1, r); RV("Cli_DBFill", e, r[0] == 0x5A);
    static TS7SZLList sl; int n = 0x2000; e = Cli_ReadSZLList(cli, &sl, &n);
    snprintf(buf, sizeof buf, "OK (%d ids)", n); report("Cli_ReadSZLList", e ? st(e) : buf);
    static TS7SZL szl; sz = sizeof szl; e = Cli_ReadSZL(cli, 0x0011, 0, &szl, &sz);
    snprintf(buf, sizeof buf, "OK (%d bytes)", sz); report("Cli_ReadSZL 0x0011", e ? st(e) : buf);
    sz = sizeof szl; e = Cli_ReadSZL(cli, 0x0424, 0, &szl, &sz);
    snprintf(buf, sizeof buf, "OK (%d bytes)", sz); report("Cli_ReadSZL 0x0424", e ? st(e) : buf);
    sz = sizeof szl; e = Cli_ReadSZL(cli, 0x00A0, 0, &szl, &sz);
    snprintf(buf, sizeof buf, "OK (%d bytes)", sz); report("Cli_ReadSZL 0x00A0 (diagnostic buffer)", e ? st(e) : buf);
    TS7CpuInfo ci; R("Cli_GetCpuInfo", Cli_GetCpuInfo(cli, &ci));
    int status = 0; R("Cli_GetPlcStatus", Cli_GetPlcStatus(cli, &status));
    TS7CpInfo cp; R("Cli_GetCpInfo", Cli_GetCpInfo(cli, &cp));
    TS7OrderCode oc; R("Cli_GetOrderCode", Cli_GetOrderCode(cli, &oc));
    TS7Protection pr; R("Cli_GetProtection", Cli_GetProtection(cli, &pr));
    tm dt; R("Cli_GetPlcDateTime", Cli_GetPlcDateTime(cli, &dt));
    tm nd = {}; nd.tm_year = 126; nd.tm_mon = 11; nd.tm_mday = 21; nd.tm_hour = 8; nd.tm_min = 30; nd.tm_sec = 15; nd.tm_wday = 1;
    R("Cli_SetPlcDateTime", Cli_SetPlcDateTime(cli, &nd));
    R("Cli_SetPlcSystemDateTime", Cli_SetPlcSystemDateTime(cli));
    TS7BlocksList bl; R("Cli_ListBlocks", Cli_ListBlocks(cli, &bl));
    static TS7BlocksOfType bt; n = 0x2000; e = Cli_ListBlocksOfType(cli, Block_DB, &bt, &n);
    snprintf(buf, sizeof buf, "OK (%d DBs)", n); report("Cli_ListBlocksOfType DB", e ? st(e) : buf);
    TS7BlockInfo bi; R("Cli_GetAgBlockInfo DB1", Cli_GetAgBlockInfo(cli, Block_DB, 1, &bi));
    static unsigned char full[70000]; int fsz = sizeof full;
    e = Cli_FullUpload(cli, Block_DB, 1, full, &fsz); R("Cli_FullUpload DB1", e); if (e) fsz = 0;
    if (fsz) R("Cli_GetPgBlockInfo (local parse of upload)", Cli_GetPgBlockInfo(cli, full, &bi, fsz));
    sz = sizeof full; R("Cli_Upload DB1", Cli_Upload(cli, Block_DB, 1, full + 0, &sz)); if (fsz) { fsz = sizeof full; Cli_FullUpload(cli, Block_DB, 1, full, &fsz); }
    if (fsz) R("Cli_Download DB1 (as uploaded)", Cli_Download(cli, 1, full, fsz)); else report("Cli_Download DB1 (as uploaded)", "skipped (no upload)");
    { unsigned char blk[108]; make_block(blk); R("Cli_Download synthetic DB1 (hdr+16 B MC7+footer)", Cli_Download(cli, 1, blk, sizeof blk)); }
    R("Cli_SetSessionPassword", Cli_SetSessionPassword(cli, (char *)"secret"));
    R("Cli_ClearSessionPassword", Cli_ClearSessionPassword(cli));
    unsigned char pduB[1024] = {0x32, 1, 0, 0, 0, 1, 0, 14, 0, 0, 4, 1, 0x12, 10, 0x10, 2, 0, 4, 0, 1, 0x84, 0, 0, 0};
    sz = 24; e = Cli_IsoExchangeBuffer(cli, pduB, &sz);
    snprintf(buf, sizeof buf, "OK (%d-byte reply)", sz); report("Cli_IsoExchangeBuffer (raw read PDU)", e ? st(e) : buf);
    R("Cli_Compress", Cli_Compress(cli, 2000));
    R("Cli_CopyRamToRom", Cli_CopyRamToRom(cli, 2000));
    R("Cli_PlcStop", Cli_PlcStop(cli));
    e = Cli_GetPlcStatus(cli, &status); report("  status after stop", e ? st(e) : (status == S7CpuStatusStop ? "STOP" : "not STOP"));
    R("Cli_PlcHotStart", Cli_PlcHotStart(cli));
    R("Cli_PlcColdStart", Cli_PlcColdStart(cli));
    e = Cli_GetPlcStatus(cli, &status); report("  status after start", e ? st(e) : (status == S7CpuStatusRun ? "RUN" : "not RUN"));
    R("Cli_Delete DB3", Cli_Delete(cli, Block_DB, 3));
    Cli_Disconnect(cli); Cli_Destroy(&cli);
    const char *names[] = {"connect as OP", "connect as BASIC"};
    for (int k = 0; k < 2; k++) {
        cli = Cli_Create(); Cli_SetParam(cli, p_u16_RemotePort, &p); Cli_SetConnectionType(cli, (word)(k + 2));
        R(names[k], Cli_ConnectTo(cli, "127.0.0.1", 0, 2)); Cli_Destroy(&cli);
    }
    cli = Cli_Create(); Cli_SetParam(cli, p_u16_RemotePort, &p);
    Cli_SetConnectionParams(cli, "127.0.0.1", 0x1000, 0x0301);
    R("connect with TSAPs 1000/0301", Cli_Connect(cli)); Cli_Destroy(&cli);
}

static S7Object srv;
static unsigned char db1[2048], db2[64], db3[16], pe[64], pa[64], mk[256], tmr[128], ctr[128];
extern "C" int snap7_server_start(uint16_t port) {
    srv = Srv_Create();
    Srv_SetParam(srv, p_u16_LocalPort, &port);
    memset(db2,0,64); memset(db3,0,16); memset(pe,0,64); memset(pa,0,64); memset(mk,0,256); memset(tmr,0,128); memset(ctr,0,128);
    for (int i = 0; i < 2048; i++) db1[i] = (unsigned char)i;
    Srv_RegisterArea(srv, srvAreaDB, 1, db1, sizeof db1);
    Srv_RegisterArea(srv, srvAreaDB, 2, db2, sizeof db2);
    Srv_RegisterArea(srv, srvAreaDB, 3, db3, sizeof db3);
    Srv_RegisterArea(srv, srvAreaPE, 0, pe, sizeof pe);
    Srv_RegisterArea(srv, srvAreaPA, 0, pa, sizeof pa);
    Srv_RegisterArea(srv, srvAreaMK, 0, mk, sizeof mk);
    Srv_RegisterArea(srv, srvAreaTM, 0, tmr, sizeof tmr);
    Srv_RegisterArea(srv, srvAreaCT, 0, ctr, sizeof ctr);
    Srv_SetCpuStatus(srv, S7CpuStatusRun);
    return Srv_StartTo(srv, "127.0.0.1");
}
extern "C" void snap7_server_stop(void) { Srv_Stop(srv); Srv_Destroy(&srv); }
