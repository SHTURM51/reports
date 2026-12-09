// FUN_140001878 size 2300

void FUN_140001878(longlong param_1,byte *param_2,byte param_3,int param_4)

{
  int iVar1;
  int iVar2;
  byte *pbVar3;
  longlong lVar4;
  longlong lVar5;
  byte local_378 [32];
  undefined8 local_358;
  longlong local_350;
  byte local_348 [400];
  undefined1 local_1b8 [16];
  undefined1 local_1a8;
  undefined4 local_160;
  int local_13c;
  byte *local_138;
  byte *local_128;
  undefined4 local_120;
  undefined4 local_fc;
  undefined4 local_f8;
  undefined1 local_e8 [16];
  undefined1 local_d8;
  undefined4 local_90;
  undefined4 local_6c;
  byte *local_68;
  byte *local_58;
  undefined4 local_50;
  undefined4 local_2c;
  undefined4 local_28;
  
  local_350 = 0;
  local_358 = 0x909090909090;
  FUN_140010da8((undefined1 *)&local_358,0x10);
  if (param_4 == 0xde) {
    local_378[0] = 0x67;
    local_378[1] = 0x38;
    local_378[2] = 0xe9;
    local_378[3] = 0x55;
    local_378[4] = 200;
    local_378[5] = 0xbd;
    local_378[6] = 0xa2;
    local_378[7] = 0x95;
    local_378[0x15] = 0;
    local_378[0x16] = 0;
    local_378[0x17] = 0;
    local_378[0x18] = 0;
    local_378[0x19] = 0;
    local_378[0x1a] = 0;
    local_378[0x1b] = 0;
    local_378[0x1c] = 0;
    local_378[0x1d] = 0;
    local_378[0x1e] = 0;
    local_378[0x1f] = 0;
    pbVar3 = local_378;
    local_378[8] = 6;
    local_378[9] = 0x45;
    local_378[10] = 0x86;
    local_378[0xb] = 0xb6;
    local_378[0xc] = 0x82;
    local_378[0xd] = 0x7b;
    local_378[0xe] = 0x24;
    local_378[0xf] = 0x57;
    local_378[0x10] = 0x66;
    local_378[0x11] = 0xb2;
    local_378[0x12] = 0x17;
    local_378[0x13] = 0xfe;
    local_378[0x14] = 0;
    lVar4 = 0x14;
    do {
      lVar5 = lVar4;
      *pbVar3 = *pbVar3 ^ param_3;
      pbVar3 = pbVar3 + 1;
      lVar4 = lVar5 + -1;
    } while (lVar4 != 0);
    iVar1 = (int)lVar5;
    local_348[0x20] = 0x1d;
    local_348[0x21] = 0x31;
    local_348[0x22] = 0xcd;
    local_348[0x23] = 0x59;
    local_348[0x24] = 0x79;
    local_348[0x25] = 0xf9;
    local_348[0x26] = 0x6b;
    local_348[0x27] = 0x11;
    local_348[0x28] = 0x14;
    local_348[0x29] = 0xea;
    local_348[0x2a] = 0x9b;
    local_348[0x2b] = 0x35;
    local_348[0x2c] = 0x95;
    local_348[0x2d] = 0x9e;
    local_348[0x2e] = 0x32;
    local_348[0x2f] = 0x4f;
    local_348[0x30] = 0x29;
    local_348[0x31] = 0xb9;
    local_348[0x32] = 0x39;
    local_348[0x33] = 0x17;
    local_348[0x34] = 0xf5;
    local_348[0x35] = 0x4f;
    local_348[0x36] = 0xa9;
    local_348[0x37] = 0xdf;
    local_348[0x38] = 0x92;
    local_348[0x39] = 0x10;
    local_348[0x3a] = 0xd7;
    local_348[0x3b] = 0x77;
    local_348[0x3c] = 0x83;
    local_348[0x3d] = 0x46;
    local_348[0x3e] = 0x3b;
    local_348[0x3f] = 0xa5;
    local_348[0x40] = 0x94;
    local_348[0x41] = 0x20;
    local_348[0x42] = 0xe8;
    local_348[0x43] = 0x3e;
    local_348[0x44] = 0x97;
    local_348[0x45] = 0xbc;
    local_348[0x46] = 0x78;
    local_348[0x47] = 1;
    local_348[0x48] = 0xdc;
    local_348[0x49] = 0xb8;
    local_348[0x4a] = 0xb6;
    local_348[0x4b] = 0x35;
    local_348[0x4c] = 0xef;
    local_348[0x4d] = 0x97;
    local_348[0x4e] = 0x8b;
    local_348[0x4f] = 0xd2;
    local_348[0x50] = 0x1e;
    local_348[0x51] = 0xb6;
    local_348[0x52] = 0xcb;
    local_348[0x53] = 0xcc;
    local_348[0x54] = 0xd;
    local_348[0x55] = 4;
    local_348[0x56] = 0xd2;
    local_348[0x57] = 0x80;
    local_348[0x58] = 0xc;
    local_348[0x59] = 0xe;
    local_348[0x5a] = 0xe5;
    local_348[0x5b] = 0xaf;
    local_348[0x5c] = 0x77;
    local_348[0x5d] = 0x79;
    local_348[0x5e] = 0xdd;
    local_348[0x5f] = 0x99;
    local_348[0x60] = 0xdb;
    local_348[0x61] = 0xf1;
    local_348[0x62] = 0x91;
    local_348[99] = 0x17;
    local_348[100] = 0xf7;
    local_348[0x65] = 0x73;
    local_348[0x66] = 0xc5;
    local_348[0x67] = 0x6f;
    local_348[0x68] = 0x82;
    local_348[0x69] = 0xed;
    local_348[0x6a] = 0x7e;
    local_348[0x6b] = 0xb3;
    local_348[0x6c] = 0x68;
    local_348[0x6d] = 0x77;
    local_348[0x6e] = 0xb6;
    local_348[0x6f] = 0x7b;
    local_348[0x70] = 10;
    local_348[0x71] = 0x69;
    local_348[0x72] = 0x50;
    local_348[0x73] = 0x72;
    local_348[0x74] = 0x32;
    local_348[0x75] = 0xfe;
    local_348[0x76] = 200;
    local_348[0x77] = 0x40;
    local_348[0x78] = 0x15;
    local_348[0x79] = 0x6d;
    local_348[0x7a] = 0x34;
    local_348[0x7b] = 0x22;
    local_348[0x7c] = 0xe6;
    local_348[0x7d] = 0x80;
    local_348[0x7e] = 0xbf;
    local_348[0x7f] = 0xf1;
    local_348[0x80] = 0xfc;
    local_348[0x81] = 0x4c;
    local_348[0x82] = 0x93;
    local_348[0x83] = 0xa6;
    local_348[0x84] = 0xdf;
    local_348[0x85] = 0x8d;
    local_348[0x86] = 0xe;
    local_348[0x87] = 0x73;
    local_348[0x88] = 0x9c;
    local_348[0x89] = 0xed;
    local_348[0x8a] = 0x35;
    local_348[0x8b] = 0x44;
    local_348[0x8c] = 0x51;
    local_348[0x8d] = 0x4b;
    local_348[0x8e] = 0x4f;
    local_348[0x8f] = 0xba;
    local_348[0x90] = 0xb1;
    local_348[0x91] = 0xa5;
    local_348[0x92] = 0x19;
    local_348[0x93] = 0x13;
    local_348[0x94] = 0x77;
    local_348[0x95] = 0x83;
    local_348[0x96] = 0xa6;
    local_348[0x97] = 0xd1;
    local_348[0x98] = 0x5e;
    local_348[0x99] = 0x91;
    local_348[0x9a] = 0x52;
    local_348[0x9b] = 0xbf;
    local_348[0x9c] = 0xdd;
    local_348[0x9d] = 0x96;
    local_348[0x9e] = 0x28;
    local_348[0x9f] = 0x3a;
    local_348[0xa0] = 0xa0;
    local_348[0xa1] = 0xae;
    local_348[0xa2] = 0x65;
    local_348[0xa3] = 0x28;
    local_348[0xa4] = 0x2a;
    local_348[0xa5] = 0x34;
    local_348[0xa6] = 0x30;
    local_348[0xa7] = 0x70;
    local_348[0xa8] = 0xdc;
    local_348[0xa9] = 0x26;
    local_348[0xaa] = 0x14;
    local_348[0xab] = 0x51;
    local_348[0xac] = 0xb;
    local_348[0xad] = 8;
    local_348[0xae] = 0xcb;
    local_348[0xaf] = 0x5d;
    local_348[0xb0] = 0xf6;
    local_348[0xb1] = 0x1b;
    local_348[0xb2] = 0x3c;
    local_348[0xb3] = 0x98;
    local_348[0xb4] = 0xe5;
    local_348[0xb5] = 0xc0;
    local_348[0xb6] = 0x72;
    local_348[0xb7] = 0x7b;
    local_348[0xb8] = 0x37;
    local_348[0xb9] = 0xb3;
    local_348[0xba] = 0x87;
    local_348[0xbb] = 0x16;
    local_348[0xbc] = 0xdd;
    local_348[0xbd] = 0xa8;
    local_348[0xbe] = 0x33;
    local_348[0xbf] = 0x7a;
    local_348[0xc0] = 0xdd;
    local_348[0xc1] = 0xf3;
    local_348[0xc2] = 0xb8;
    local_348[0xc3] = 9;
    local_348[0xc4] = 0xa5;
    local_348[0xc5] = 0xfd;
    local_348[0xc6] = 0x99;
    local_348[199] = 0x33;
    local_348[200] = 0xae;
    local_348[0xc9] = 0x10;
    local_348[0xca] = 0x95;
    local_348[0xcb] = 199;
    local_348[0xcc] = 0x1a;
    local_348[0xcd] = 0xa4;
    local_348[0xce] = 0x90;
    local_348[0xcf] = 0xde;
    local_348[0xd0] = 0x94;
    local_348[0xd1] = 0xcc;
    local_348[0xd2] = 0xbd;
    local_348[0xd3] = 0xfb;
    local_348[0xd4] = 0x48;
    local_348[0xd5] = 0xde;
    local_348[0xd6] = 0xe3;
    local_348[0xd7] = 99;
    local_348[0xd8] = 0xb2;
    local_348[0xd9] = 0xd9;
    local_348[0xda] = 0xf7;
    local_348[0xdb] = 0xe5;
    local_348[0xdc] = 0x6c;
    local_348[0xdd] = 0xf9;
    local_348[0xde] = 0x34;
    local_348[0xdf] = 0xa7;
    local_348[0xe0] = 0x76;
    local_348[0xe1] = 0x66;
    local_348[0xe2] = 0x94;
    local_348[0xe3] = 0x12;
    local_348[0xe4] = 0x20;
    local_348[0xe5] = 0x35;
    local_348[0xe6] = 0x17;
    local_348[0xe7] = 0xaf;
    local_348[0xe8] = 0xe4;
    local_348[0xe9] = 0xc;
    local_348[0xea] = 0xe3;
    local_348[0xeb] = 0xba;
    local_348[0xec] = 0xe1;
    local_348[0xed] = 0xad;
    local_348[0xee] = 0xdf;
    local_348[0xef] = 0x90;
    local_348[0xf0] = 0xbf;
    local_348[0xf1] = 0x5f;
    local_348[0xf2] = 0xc2;
    local_348[0xf3] = 0xb0;
    local_348[0xf4] = 200;
    local_348[0xf5] = 0xe;
    local_348[0xf6] = 0x43;
    local_348[0xf7] = 4;
    local_348[0xf8] = 0xaa;
    local_348[0xf9] = 0xf0;
    local_348[0xfa] = 0xf6;
    local_348[0xfb] = 0x4f;
    local_348[0xfc] = 0x5a;
    local_348[0xfd] = 0x8f;
    local_348[0xfe] = 0xa2;
    local_348[0xff] = 0x94;
    local_348[0x100] = 0x74;
    local_348[0x101] = 0xdc;
    local_348[0x102] = 0xc5;
    local_348[0x103] = 10;
    local_348[0x104] = 0xb2;
    local_348[0x105] = 0x5f;
    local_348[0x106] = 0xa4;
    local_348[0x107] = 0xc2;
    local_348[0x108] = 0x62;
    local_348[0x109] = 0x60;
    local_348[0x10a] = 0x5b;
    local_348[0x10b] = 0xe4;
    local_348[0x10c] = 0x2a;
    local_348[0x10d] = 0xf9;
    local_348[0x10e] = 0xe0;
    local_348[0x10f] = 0xf7;
    local_348[0x110] = 0xf1;
    local_348[0x111] = 0x81;
    local_348[0x112] = 0xa6;
    local_348[0x113] = 0xe1;
    local_348[0x114] = 0x9b;
    local_348[0x115] = 0x9e;
    local_348[0x116] = 0x1f;
    local_348[0x117] = 0xe3;
    local_348[0x118] = 0x71;
    local_348[0x119] = 0x3b;
    local_348[0x11a] = 0xd6;
    local_348[0x11b] = 0xf4;
    local_348[0x11c] = 0x78;
    local_348[0x11d] = 0xeb;
    local_348[0x11e] = 0x6d;
    local_348[0x11f] = 2;
    local_348[0x120] = 0x48;
    local_348[0x121] = 0x5b;
    local_348[0x122] = 0xcc;
    local_348[0x123] = 0xaa;
    local_348[0x124] = 0;
    local_348[0x125] = 0;
    local_348[0x126] = 0;
    local_348[0x127] = 0;
    local_348[0x128] = 0;
    local_348[0x129] = 0;
    local_348[0x12a] = 0;
    local_348[299] = 0;
    local_348[300] = 0;
    local_348[0x12d] = 0;
    local_348[0x12e] = 0;
    local_348[0x12f] = 0;
    FUN_140010da8(param_2,(ulonglong)(iVar1 + 5));
    *param_2 = 0x2f;
    param_2[5] = 0x2f;
    FUN_140010d78((longlong)(param_2 + 1),local_348 + (ulonglong)param_3 * 4 + 0x20,
                  (ulonglong)(iVar1 + 3));
    local_50 = 0;
    local_d8 = 0xdb;
    local_58 = local_378;
    local_2c = 0x77;
    local_28 = 0x10;
    local_90 = 0xf3;
    local_6c = 4;
    local_68 = param_2 + 1;
    FUN_14000d4d8((longlong)local_e8);
  }
  else if ((byte)(param_3 - 1) < 0x40) {
    if (param_3 == 1) {
      FUN_140002498(param_2);
    }
    else if (param_3 == 2) {
      FUN_140002518(param_2);
    }
    else if (param_3 == 3) {
      FUN_140002598(param_2);
    }
    else if (param_3 == 4) {
      FUN_140002628(param_2);
    }
    else if (param_3 == 5) {
      FUN_140002688(param_2);
    }
    else if (param_3 == 6) {
      FUN_1400026e8(param_2);
    }
    else if (param_3 == 7) {
      FUN_140002768(param_2);
    }
    else if (param_3 == 8) {
      FUN_1400027d8(param_2);
    }
    else if (param_3 == 9) {
      FUN_140002868(param_2);
    }
    else if (param_3 == 10) {
      FUN_1400028e8(param_2);
    }
    else if (param_3 == 0xb) {
      FUN_140002948(param_2);
    }
    else if (param_3 == 0xc) {
      FUN_1400029a8(param_2);
    }
    else if (param_3 == 0xd) {
      FUN_140002a08(param_2);
    }
    else if (param_3 == 0xe) {
      FUN_140002a68(param_2);
    }
    else if (param_3 == 0xf) {
      FUN_140002ad8(param_2);
    }
    else if (param_3 == 0x10) {
      FUN_140002b58(param_2);
    }
    else if (param_3 == 0x11) {
      FUN_140002bb8(param_2);
    }
    else if (param_3 == 0x12) {
      FUN_140002c28(param_2);
    }
    else if (param_3 == 0x13) {
      FUN_140002c88(param_2);
    }
    else if (param_3 == 0x14) {
      FUN_140002cf8(param_2);
    }
    else if (param_3 == 0x15) {
      FUN_140002d78(param_2);
    }
    else if (param_3 == 0x16) {
      FUN_140002df8(param_2);
    }
    else if (param_3 == 0x17) {
      FUN_140002e58(param_2);
    }
    else if (param_3 == 0x18) {
      FUN_140002eb8(param_2);
    }
    else if (param_3 == 0x19) {
      FUN_140002f18(param_2);
    }
    else if (param_3 == 0x1a) {
      FUN_140002f88(param_2);
    }
    else if (param_3 == 0x1b) {
      FUN_140002fe8(param_2);
    }
    else if (param_3 == 0x1c) {
      FUN_140003048(param_2);
    }
    else if (param_3 == 0x1d) {
      FUN_1400030a8(param_2);
    }
    else if (param_3 == 0x1e) {
      FUN_140003108(param_2);
    }
    else if (param_3 == 0x1f) {
      FUN_140003178(param_2);
    }
    else if (param_3 == 0x20) {
      FUN_1400031e8(param_2);
    }
    else if (param_3 == 0x21) {
      FUN_140003248(param_2);
    }
    else if (param_3 == 0x22) {
      FUN_1400032c8(param_2);
    }
    else if (param_3 == 0x23) {
      FUN_140003338(param_2);
    }
    else if (param_3 == 0x24) {
      FUN_140003398(param_2);
    }
    else if (param_3 == 0x25) {
      FUN_140003418(param_2);
    }
    else if (param_3 == 0x26) {
      FUN_140003498(param_2);
    }
    else if (param_3 == 0x27) {
      FUN_1400034f8(param_2);
    }
    else if (param_3 == 0x28) {
      FUN_140003578(param_2);
    }
    else if (param_3 == 0x29) {
      FUN_1400035e8(param_2);
    }
    else if (param_3 == 0x2a) {
      FUN_140003658(param_2);
    }
    else if (param_3 == 0x2b) {
      FUN_1400036b8(param_2);
    }
    else if (param_3 == 0x2c) {
      FUN_140003718(param_2);
    }
    else if (param_3 == 0x2d) {
      FUN_140003788(param_2);
    }
    else if (param_3 == 0x2e) {
      FUN_1400037e8(param_2);
    }
    else if (param_3 == 0x2f) {
      FUN_140003848(param_2);
    }
    else if (param_3 == 0x30) {
      FUN_1400038c8(param_2);
    }
    else if (param_3 == 0x31) {
      FUN_140003928(param_2);
    }
    else if (param_3 == 0x32) {
      FUN_140003998(param_2);
    }
    else if (param_3 == 0x33) {
      FUN_1400039f8(param_2);
    }
    else if (param_3 == 0x34) {
      FUN_140003a78(param_2);
    }
    else if (param_3 == 0x35) {
      FUN_140003ad8(param_2);
    }
    else if (param_3 == 0x36) {
      FUN_140003b58(param_2);
    }
    else if (param_3 == 0x37) {
      FUN_140003bd8(param_2);
    }
    else if (param_3 == 0x38) {
      FUN_140003c48(param_2);
    }
    else if (param_3 == 0x39) {
      FUN_140003ca8(param_2);
    }
    else if (param_3 == 0x3a) {
      FUN_140003d28(param_2);
    }
    else if (param_3 == 0x3b) {
      FUN_140003d98(param_2);
    }
    else if (param_3 == 0x3c) {
      FUN_140003e08(param_2);
    }
    else if (param_3 == 0x3d) {
      FUN_140003e78(param_2);
    }
    else if (param_3 == 0x3e) {
      FUN_140003ed8(param_2);
    }
    else if (param_3 == 0x3f) {
      FUN_140003f38(param_2);
    }
    else if (param_3 == 0x40) {
      FUN_140003fa8(param_2);
    }
    local_348[0x130] = 0;
    FUN_140010dc8(local_348 + 0x131,0,0x5f);
    local_348[0] = 0;
    local_348[1] = 0;
    local_348[2] = 0;
    local_348[3] = 0;
    local_348[4] = 0;
    local_348[5] = 0;
    local_348[6] = 0;
    local_348[7] = 0;
    local_348[8] = 0;
    local_348[9] = 0;
    local_348[10] = 0;
    local_348[0xb] = 0;
    local_348[0xc] = 0;
    local_348[0xd] = 0;
    local_348[0xe] = 0;
    local_348[0xf] = 0;
    local_348[0x10] = 0;
    local_348[0x11] = 0;
    local_348[0x12] = 0;
    local_348[0x13] = 0;
    local_348[0x14] = 0;
    local_348[0x15] = 0;
    local_348[0x16] = 0;
    local_348[0x17] = 0;
    local_348[0x18] = 0;
    local_348[0x19] = 0;
    local_348[0x1a] = 0;
    local_348[0x1b] = 0;
    local_348[0x1c] = 0;
    local_348[0x1d] = 0;
    local_348[0x1e] = 0;
    local_348[0x1f] = 0;
    FUN_140010d78((longlong)local_348,(undefined1 *)(param_1 + 0x69c),0x14);
    iVar1 = FUN_14000dc58(local_348 + 0x130,param_2);
    pbVar3 = local_348;
    lVar4 = 0x14;
    do {
      lVar5 = lVar4;
      *pbVar3 = *pbVar3 ^ param_3;
      pbVar3 = pbVar3 + 1;
      lVar4 = lVar5 + -1;
    } while (lVar4 != 0);
    local_138 = local_348 + 0x130;
    local_120 = 0;
    local_128 = local_348;
    local_1a8 = 0xdb;
    local_fc = 0x77;
    local_f8 = 0x10;
    local_160 = 0xf3;
    local_13c = iVar1;
    FUN_14000d4d8((longlong)local_1b8);
    iVar2 = FUN_140010f68((char *)param_2);
    FUN_140010da8(param_2,(ulonglong)(iVar2 + 2));
    if (local_350 == 0) {
      local_350 = 0x909090909090;
      FUN_140010da8((undefined1 *)&local_358,(ulonglong)((int)lVar5 + 0xf));
    }
    FUN_14000da88((char *)param_2,(longlong)(local_348 + 0x130),iVar1);
  }
  return;
}

