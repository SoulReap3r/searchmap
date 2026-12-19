local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"

description = [[
Signs on as an ordinary IRC client (NICK/USER, no password) and reads the
version the server announces in its 002/004 welcome lines. Waits up to 30 s,
so servers that first try a reverse-DNS or ident lookup still answer
(irc-info gives up after 6 s). Writes the version into the port's service.
]]
author = "searchmap"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.port_or_service({6660,6661,6662,6663,6664,6665,6666,6667,6668,6669,6697,7000}, {"irc", "ircs", "ircs-u"})

local KNOWN = {  -- prefix in the version string -> product name nmap uses
  {"^Unreal(.+)$", "UnrealIRCd"}, {"^UnrealIRCd%-(.+)$", "UnrealIRCd"},
  {"^InspIRCd%-(.+)$", "InspIRCd"}, {"^hybrid%-(.+)$", "Hybrid ircd"},
  {"^ircd%-ratbox%-(.+)$", "ircd-ratbox"}, {"^charybdis%-(.+)$", "charybdis"},
  {"^ngircd%-(.+)$", "ngIRCd"}, {"^solanum%-(.+)$", "solanum"}, {"^u(2%..+)$", "ircu"},
}

local function ask(host, port)
  local sock = nmap.new_socket()
  sock:set_timeout(30000)
  local tunnel = port.version and port.version.service_tunnel == "ssl" and "ssl" or "tcp"
  local ok, err = sock:connect(host, port, tunnel)
  if not ok then return nil end
  local nick = "smap" .. math.random(1000, 9999)
  sock:send(("NICK %s\r\nUSER %s 0 * :%s\r\n"):format(nick, nick, nick))
  local buf, raw, deadline = "", nil, nmap.clock_ms() + 30000
  while nmap.clock_ms() < deadline do
    local got, data = sock:receive()
    if not got then break end
    buf = buf .. data
    for ping in buf:gmatch("PING (:?[^\r\n]+)") do sock:send("PONG " .. ping .. "\r\n") end
    raw = buf:match(" 002 %S+ :[^\r\n]-running version ([^%s\r\n]+)")
          or buf:match(" 004 %S+ %S+ ([^%s\r\n]+)")
    if raw or buf:match("\nERROR ") then break end
  end
  sock:send("QUIT\r\n"); sock:close()
  if not raw then stdnse.debug1("no version; server said: %s", buf:sub(1, 300)) end
  return raw, buf
end

local function throttled(said)
  said = (said or ""):lower()
  return said:match("throttl") or said:match("too many") or said:match("too fast")
end

action = function(host, port)
  -- One sign-on at a time per host: UnrealIRCd and others refuse a second
  -- unregistered connection from one address ("Too many unknown connections").
  local lock = nmap.mutex("smap-irc-" .. host.ip)
  lock "lock"
  -- A daemon usually listens on several ports (6667, 6697, ...): once one
  -- port has answered, the others on this host are the same server, so reuse
  -- that answer instead of signing on again into its reconnect throttle.
  local reg = nmap.registry["smap-irc"] or {}
  nmap.registry["smap-irc"] = reg
  local seen = reg[host.ip]
  local raw, said, shared
  if seen then
    raw, shared = seen.raw, seen.port
  else
    raw, said = ask(host, port)
    -- A server that throttles reconnects is usually still counting nmap's
    -- own -sV probes: wait one throttle window (60 s on UnrealIRCd) and ask once more.
    if not raw and throttled(said) then
      stdnse.debug1("server throttled us; waiting 61 s before asking again")
      stdnse.sleep(61)
      raw, said = ask(host, port)
    end
    if raw then reg[host.ip] = {raw = raw, port = port.number} end
  end
  lock "done"
  if not raw then return nil end
  local product, version
  for _, k in ipairs(KNOWN) do
    local v = raw:match(k[1])
    if v then product, version = k[2], (v:gsub("^[%-%.]", "")); break end
  end
  port.version = port.version or {}
  port.version.name = port.version.name or "irc"
  if product then
    port.version.product, port.version.version = product, version
  elseif not port.version.version or port.version.version == "" then
    port.version.version = raw
  end
  nmap.set_port_version(host, port, "hardmatched")
  if shared then
    return ("server announces version %s (same server as port %d)"):format(raw, shared)
  end
  return "server announces version " .. raw
end
