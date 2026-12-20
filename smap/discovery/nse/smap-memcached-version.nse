local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"

description = [[
Asks a memcached server its version with the text protocol's 'version'
command (nmap's memcached-info prints stats but not the version) and writes
it into the service version.
]]

author = "searchmap"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"safe", "version"}

portrule = shortport.port_or_service(11211, "memcached", {"tcp"})

action = function(host, port)
  local socket = nmap.new_socket()
  socket:set_timeout(5000)
  if not socket:connect(host, port) then return nil end
  socket:send("version\r\n")
  local ok, data = socket:receive_lines(1)
  socket:close()
  if not ok or not data then return nil end
  local ver = data:match("VERSION%s+([%w%.%-]+)")
  if not ver then return nil end
  port.version = port.version or {}
  port.version.name = "memcached"
  port.version.product = port.version.product or "Memcached"
  port.version.version = ver
  nmap.set_port_version(host, port, "hardmatched")
  return "Version: " .. ver
end
