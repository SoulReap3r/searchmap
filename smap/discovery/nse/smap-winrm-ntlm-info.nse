local base64 = require "base64"
local http = require "http"
local shortport = require "shortport"
local smbauth = require "smbauth"
local stdnse = require "stdnse"

description = [[
Asks WinRM (5985/5986, the WS-Management /wsman endpoint) for its NTLM
challenge and reports the Windows build (Product_Version) and the computer and
domain names it carries. http-ntlm-info cannot: it sends a GET with the NTLM
scheme, and WinRM answers a GET with 405 and accepts only POST with the
Negotiate scheme. One POST, no credentials; the output uses rdp-ntlm-info's
field names.
]]
author = "searchmap"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.port_or_service({5985, 5986, 47001}, {"wsman", "wsmans"}, "tcp", "open")

-- NTLMSSP NEGOTIATE as http-ntlm-info sends it, carried in the Negotiate scheme
local NEGOTIATE = "TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw=="

action = function(host, port)
  local opts = {header = {["Authorization"] = "Negotiate " .. NEGOTIATE,
                          ["Content-Type"] = "application/soap+xml;charset=UTF-8"},
                no_cache = true, redirect_ok = false}
  local resp = http.post(host, port, "/wsman", opts, nil, "")
  if not resp or not resp.header then return nil end
  local auth = resp.header["www-authenticate"] or ""
  local blob = auth:match("Negotiate%s+([%w+/=]+)") or auth:match("NTLM%s+([%w+/=]+)")
  if not blob then
    stdnse.debug1("no NTLM challenge (status %s, www-authenticate %q)", tostring(resp.status), auth)
    return nil
  end
  local raw = base64.dec(blob)
  local start = raw:find("NTLMSSP\0", 1, true)
  if not start then return nil end
  local info = smbauth.get_host_info_from_security_blob(raw:sub(start))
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
  return out
end
