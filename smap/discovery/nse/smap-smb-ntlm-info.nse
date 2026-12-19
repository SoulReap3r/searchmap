local nmap = require "nmap"
local shortport = require "shortport"
local smb = require "smb"
local smb2 = require "smb2"
local smbauth = require "smbauth"
local stdnse = require "stdnse"
local datetime = require "datetime"

description = [[
Asks an SMB2/3 server for its NTLM challenge and reports what the challenge
names: the Windows build (Product_Version), and the NetBIOS and DNS computer
and domain names. It sends a negotiate and one session-setup carrying an NTLM
NEGOTIATE message, reads the server's CHALLENGE and disconnects: no
credentials are sent and no session is made.

smb-os-discovery reads the same facts over SMB1, which current Windows turns
off; this script reads them over SMB2. The output uses rdp-ntlm-info's field
names so one parser reads both. Samba answers with build 0 (it does not give
its version this way); that is reported as it is.
]]
author = "searchmap"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.port_or_service({445}, {"microsoft-ds"}, "tcp", "open")

-- NTLMSSP NEGOTIATE (40 bytes, version field present) inside a SPNEGO
-- NegTokenInit that offers only NTLMSSP (OID 1.3.6.1.4.1.311.2.2.10)
local NTLM_NEGOTIATE =
  "NTLMSSP\0" ..
  "\x01\x00\x00\x00" ..                 -- type 1
  "\xB7\x82\x08\xE2" ..                 -- flags (as rdp-ntlm-info sends)
  "\x00\x00\x00\x00\x00\x00\x00\x00" .. -- domain: none
  "\x00\x00\x00\x00\x00\x00\x00\x00" .. -- workstation: none
  "\x0A\x00\x63\x45\x00\x00\x00\x0F"    -- version 10.0.17763, NTLM revision 15
local SPNEGO =
  "\x60\x48" ..
    "\x06\x06\x2B\x06\x01\x05\x05\x02" ..
    "\xA0\x3E" .. "\x30\x3C" ..
      "\xA0\x0E" .. "\x30\x0C" .. "\x06\x0A\x2B\x06\x01\x04\x01\x82\x37\x02\x02\x0A" ..
      "\xA2\x2A" .. "\x04\x28" .. NTLM_NEGOTIATE

local function challenge(host)
  local status, state = smb.start(host)
  if not status then return nil, "connect: " .. tostring(state) end
  local ok, err = smb2.negotiate_v2(state)
  if not ok then smb.stop(state); return nil, "negotiate: " .. tostring(err) end
  -- the negotiate went out as MessageId 0; a repeated id drops the connection
  local header = smb2.smb2_encode_header_sync(state, 0x0001, {CreditR = 1, CreditCharge = 1, MessageId = 1})
  local body = string.pack("<I2 B B I4 I4 I2 I2 I8",
    25,           -- StructureSize
    0,            -- Flags
    1,            -- SecurityMode: signing enabled
    0,            -- Capabilities
    0,            -- Channel
    64 + 24,      -- SecurityBufferOffset (header + this fixed part)
    #SPNEGO,      -- SecurityBufferLength
    0             -- PreviousSessionId
  ) .. SPNEGO
  ok, err = smb2.smb2_send(state, header, body)
  if not ok then smb.stop(state); return nil, "send: " .. tostring(err) end
  local rstatus, rheader, rdata = smb2.smb2_read(state)
  local recvtime = os.time()
  smb.stop(state)
  if not rstatus then return nil, "read: " .. tostring(rheader) end
  local start = (rdata or ""):find("NTLMSSP\0\x02\0\0\0", 1, true)
  if not start then return nil, "no NTLM challenge in the reply" end
  return rdata:sub(start), recvtime
end

action = function(host, port)
  local blob, recvtime = challenge(host)
  if not blob then
    stdnse.debug1("%s", recvtime)
    return nil
  end
  local info = smbauth.get_host_info_from_security_blob(blob)
  if not info then return nil end
  local out = stdnse.output_table()
  out.Target_Name = info.target_realm
  local function put(key, val) if val and #val > 0 then out[key] = val end end
  put("NetBIOS_Domain_Name", info.netbios_domain_name)
  put("NetBIOS_Computer_Name", info.netbios_computer_name)
  put("DNS_Domain_Name", info.dns_domain_name)
  put("DNS_Computer_Name", info.fqdn)
  put("DNS_Tree_Name", info.dns_forest_name)
  if info.os_major_version then
    out.Product_Version = string.format("%d.%d.%d", info.os_major_version,
      info.os_minor_version, info.os_build)
  end
  if info.timestamp and info.timestamp > 0 then
    local unixstamp = info.timestamp // 10000000 - 11644473600
    datetime.record_skew(host, unixstamp, recvtime)
    out.System_Time = datetime.format_timestamp(unixstamp, 0)
  end
  return out
end
