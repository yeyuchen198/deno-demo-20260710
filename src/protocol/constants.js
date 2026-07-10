export const CMD_WASTE = 0;
export const CMD_SYN = 1;
export const CMD_PSH = 2;
export const CMD_FIN = 3;
export const CMD_SETTINGS = 4;
export const CMD_ALERT = 5;
export const CMD_UPDATE_PADDING_SCHEME = 6;
export const CMD_SYNACK = 7;
export const CMD_HEART_REQUEST = 8;
export const CMD_HEART_RESPONSE = 9;
export const CMD_SERVER_SETTINGS = 10;

export const HEADER_SIZE = 7;
export const MAX_FRAME_PAYLOAD_SIZE = 65535;
export const PROTOCOL_VERSION = 2;
export const DEFAULT_CLIENT_NAME = "deno-anytls/0.1.0";

export const DEFAULT_PADDING_SCHEME = `stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000`;
