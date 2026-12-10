--[[
   Wireshark dissector for ITU-T G984.4 and G988 OMCI frames.
   Copyright (C) 2012 Technicolor
   Authors:
   Dirk Van Aken (dirk.vanaken@technicolor.com),
   Olivier Hardouin (olivier.hardouin@technicolor.com)

   This program is free software; you can redistribute it and/or
   modify it under the terms of the GNU General Public License
   as published by the Free Software Foundation; version 2
   of the License.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program; if not, write to the Free Software
   Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

   Description:
   Wireshark dissector for ONT Management and Control Interface (OMCI) protocol (ITU-T G984.4, ITU-T G988)
   This protocol is used on Gigabit Passive Optical Network (GPON) between Optical Line Termition (OLT, the network side) and Optical Network Termination (ONT, the end user side) units.
   This is management protocol used to configure services (like Ethernet, QoS, Video overlay, Tx/Rx control) on the ONT.
   The dissector applies on UDP or Ethernet packet that contains a copy of OMCI data going between ONT and OLT as explained in appendix III of ITU-T G988

   Links that were used to create this dissector:
   General presentation about WS dissector in Lua: http://sharkfest.wireshark.org/sharkfest.09/DT06_Bjorlykke_Lua%20Scripting%20in%20Wireshark.pdf
   Standard Wireshark dissector: http://www.wireshark.org/docs/wsug_html_chunked/wslua_dissector_example.html
   Lua Support in Wireshark: http://www.wireshark.org/docs/wsug_html_chunked/wsluarm.html
   Nice Wireshark dissector example: http://thomasfischer.biz/?p=175
   Another nice Wireshark dissector example: http://code.google.com/p/eathena/source/browse/devel/FlavioJS/athena.lua?r=9341

   Note from the author:
   *) Not all ME classes described in the OMCI standards are supported in this dissector (any support to complete the list is very welcome)
   *) This implementation is the first LUA SW written by the author. It (certainly) could be more efficient (any comment is welcome)

--]]

function toBinStr(hexStr)
	local num = tonumber(hexStr, 16)
	local binaryStr = ""
	repeat
		binaryStr = tostring(num % 2) .. binaryStr
		num = math.floor(num / 2)
	until num == 0
	return binaryStr
end

-- Create a new dissector
omciproto = Proto ("omci", "OMCI Protocol")

-- init function
function omciproto.init()
end

local msgtype_meta = {
  __index = function(t, k)
    if k < 4 or k > 28 then
      return "Reserved"
    end
  end
}

local msgtype = {
	[4]  = "Create",
	[5]  = "Create Complete Connection",
	[6]  = "Delete",
	[7]  = "Delete Complete Connection",
	[8]  = "Set",
	[9]  = "Get",
	[10] = "Get Complete Connection",
	[11] = "Get All Alarms",
	[12] = "Get All Alarms Next",
	[13] = "MIB Upload",
	[14] = "MIB Upload Next",
	[15] = "MIB Reset",
	[16] = "Alarm",
	[17] = "Attribute Value Change",
	[18] = "Test",
	[19] = "Start Software Download",
	[20] = "Download Section",
	[21] = "End Software Download",
	[22] = "Activate Software",
	[23] = "Commit Software",
	[24] = "Synchronize Time",
	[25] = "Reboot",
	[26] = "Get Next",
	[27] = "Test Result",
	[28] = "Get Current Data"
}
setmetatable(msgtype, msgtype_meta)

local msg_result_meta = {
  __index = function(t, k)
    if k == 7 or k == 8 or k > 9 then
      return "Unknown"
    end
  end
}

local msg_result= {
	[0] = "Command processed successfully",
	[1] = "Command processing error",
	[2] = "Command not supported",
	[3] = "Command parameter error",
	[4] = "Unknown managed entity",
	[5] = "Unknown managed entity instance",
	[6] = "Device busy",
	[9] = "Attribute failed or unknown"
}
setmetatable(msg_result, msg_result_meta)

local test_message_name = {}
local test_message_name_meta = {
	__index = function(t, k)
		if k >= 0 and k <= 6 then
			return "Reserved for future use (" .. k .. ")"
		elseif k == 7 then
			return "Self test"
		elseif k > 7 and k <=255 then
			return "Vendor specific (" .. k .. ")"
		else
			return "***ERROR: Not a Test ID*** (" .. k .. ")"
		end
	end
}
setmetatable(test_message_name, test_message_name_meta)

local mt2 = {
  __index = function(t2, k)
	local returntable = {}
	if k >= 172 and k <= 239 then
		returntable.me_class_name= "Reserved for future B-PON managed entities (" .. k .. ")"
	elseif k >= 240 and k <= 255 then
		returntable.me_class_name= "Reserved for vendor-specific managed entities (" .. k .. ")"
	elseif k >= 343 and k <= 65279 then
		returntable.me_class_name= "Reserved for future standardization (" .. k .. ")"
	elseif k >= 65280 and k <= 65535 then
		returntable.me_class_name= "Reserved for vendor-specific use (" .. k .. ")"
	else
		returntable.me_class_name= "***TBD*** (" .. k .. ")"
    end
	return returntable
  end
}

local omci_def = {
[2] = { me_class_name = "ONT Data",
	{ attname="MIB Data Sync", length=1, setbycreate=false }},

[4] = { me_class_name = "PON IF line card - Doesn't documented at ITU-T file G.984.4",
	{ attname="Not_identified", length=4, setbycreate=false },
	{ attname="Not_identified", length=4, setbycreate=false },
	{ attname="Not_identified", length=4, setbycreate=false },
	{ attname="Not_identified", length=4, setbycreate=false },
	{ attname="Not_identified", length=4, setbycreate=false },
	{ attname="Not_identified", length=4, setbycreate=false }},

[5] = { me_class_name = "Cardholder",
	{ attname="Actual Plug-in Unit Type", length=1, setbycreate=false },
	{ attname="Expected Plug-in Unit Type", length=1, setbycreate=false },
	{ attname="Expected Port Count", length=1, setbycreate=false },
	{ attname="Expected Equipment Id", length=20, setbycreate=false },
	{ attname="Actual Equipment Id", length=20, setbycreate=false },
	{ attname="Protection Profile Pointer", length=1, setbycreate=false },
	{ attname="Invoke Protection Switch", length=1, setbycreate=false },
	{ attname="Alarm-reporting control (ARC)", length=1, setbycreate=false},
	{ attname="ARC interval", length=1, setbycreate=false}},

[6] = { me_class_name = "Circuit Pack",
	{ attname="Type",                           length=1,  setbycreate=true  },
	{ attname="Number of ports",                length=1,  setbycreate=false },
	{ attname="Serial Number",                  length=8,  setbycreate=false },
	{ attname="Version",                        length=14, setbycreate=false },
	{ attname="Vendor Id",                      length=4,  setbycreate=false },
	{ attname="Administrative State",           length=1,  setbycreate=true  },
	{ attname="Operational State",              length=1,  setbycreate=false },
	{ attname="Bridged or IP Ind",              length=1,  setbycreate=false },
	{ attname="Equipment Id",                   length=20, setbycreate=false },
	{ attname="Card Configuration",             length=1,  setbycreate=true  },
	{ attname="Total T-CONT Buffer Number",     length=1,  setbycreate=false },
	{ attname="Total Priority Queue Number",    length=1,  setbycreate=false },
	{ attname="Total Traffic Scheduler Number", length=1,  setbycreate=false },
	{ attname="Power Shed Override",            length=4,  setbycreate=false }},

[7] = { me_class_name = "Software Image",
	{ attname="Version", length=14, setbycreate=false },
	{ attname="Is committed", length=1, setbycreate=false },
	{ attname="Is active", length=1, setbycreate=false },
	{ attname="Is valid", length=1, setbycreate=false },
	{ attname="Product code", length=25, setbycreate=false},
	{ attname="Image hash", length=16, setbycreate=false}},

[11] = { me_class_name = "PPTP Ethernet UNI",
	 { attname="Expected Type",                   length=1, setbycreate=false },
	 { attname="Sensed Type",                     length=1, setbycreate=false },
	 { attname="Auto Detection Configuration",    length=1, setbycreate=false },
	 { attname="Ethernet Loopback Configuration", length=1, setbycreate=false },
	 { attname="Administrative State",            length=1, setbycreate=false },
	 { attname="Operational State",               length=1, setbycreate=false },
	 { attname="Configuration Ind",               length=1, setbycreate=false },
	 { attname="Max Frame Size",                  length=2, setbycreate=false },
	 { attname="DTE or DCE",                      length=1, setbycreate=false },
	 { attname="Pause Time",                      length=2, setbycreate=false },
	 { attname="Bridged or IP Ind",               length=1, setbycreate=false },
	 { attname="ARC",                             length=1, setbycreate=false },
	 { attname="ARC Interval",                    length=1, setbycreate=false },
	 { attname="PPPoE Filter",                    length=1, setbycreate=false },
	 { attname="Power Control",                   length=1, setbycreate=false }},

[14] = { me_class_name ="Interworking VCC termination point",
	 { attname="VCI value",                           length=2, setbycreate=true  },
	 { attname="VP network CTP connectivity pointer", length=2, setbycreate=true  },
	 { attname="Deprecated 1",                        length=1, setbycreate=true  },
	 { attname="Deprecated 2",                        length=2, setbycreate=true  },
	 { attname="AAL5 profile pointer",                length=2, setbycreate=true  },
	 { attname="Deprecated 3",                        length=2, setbycreate=true  },
	 { attname="AAL loopback configuration",          length=1, setbycreate=false },
	 { attname="PPTP counter",                        length=1, setbycreate=false },
	 { attname="Operational state",                   length=1, setbycreate=false }},

[24] = { me_class_name = "Ethernet PM History Data",
	 { attname="Interval End Time",                   length=1, setbycreate=false },
	 { attname="Threshold Data 1/2 Id",               length=2, setbycreate=true  },
	 { attname="FCS errors Drop events",              length=4, setbycreate=false },
	 { attname="Excessive Collision Counter",         length=4, setbycreate=false },
	 { attname="Late Collision Counter",              length=4, setbycreate=false },
	 { attname="Frames too long",                     length=4, setbycreate=false },
	 { attname="Buffer overflows on Receive",         length=4, setbycreate=false },
	 { attname="Buffer overflows on Transmit",        length=4, setbycreate=false },
	 { attname="Single Collision Frame Counter",      length=4, setbycreate=false },
	 { attname="Multiple Collisions Frame Counter",   length=4, setbycreate=false },
	 { attname="SQE counter",                         length=4, setbycreate=false },
	 { attname="Deferred Transmission Counter",       length=4, setbycreate=false },
	 { attname="Internal MAC Transmit Error Counter", length=4, setbycreate=false },
	 { attname="Carrier Sense Error Counter",         length=4, setbycreate=false },
	 { attname="Alignment Error Counter",             length=4, setbycreate=false },
	 { attname="Internal MAC Receive Error Counter",  length=4, setbycreate=false }},

[40] = { me_class_name = "PON physical path termination point - Doesn't documented at ITU-T file G.984.4",
	{ attname="Not_identified", length=4, setbycreate=false }},

[44] = { me_class_name = "Vendor Specific",
	 { attname="Sub-Entity", length=1, setbycreate=true },
	 subentity_attr = {}},

[45] = { me_class_name = "MAC Bridge Service Profile",
	{ attname="Spanning tree ind", length=1, setbycreate=true },
	{ attname="Learning ind", length=1, setbycreate=true },
	{ attname="Port bridging ind", length=1, setbycreate=true },
	{ attname="Priority", length=2, setbycreate=true },
	{ attname="Max age", length=2, setbycreate=true },
	{ attname="Hello time", length=2, setbycreate=true },
	{ attname="Forward delay", length=2, setbycreate=true },
	{ attname="Unknown MAC address discard", length=1, setbycreate=true },
	{ attname="MAC learning depth", length=1, setbycreate=true },
    { attname="Dynamic filtering ageing time", length=4, setbycreate=false}},

[46] = { me_class_name = "MAC bridge configuration data",
	 { attname="Bridge MAC address", length=6, setbycreate=false },
	 { attname="Bridge priority",    length=2, setbycreate=false },
	 { attname="Designated root",    length=8, setbycreate=false },
	 { attname="Root path cost",     length=4, setbycreate=false },
	 { attname="Bridge port count",  length=1, setbycreate=false },
	 { attname="Root port num",      length=1, setbycreate=false },
	 { attname="Hello time",         length=2, setbycreate=false },
	 { attname="Forward delay",      length=2, setbycreate=false }},

[47] = { me_class_name = "MAC bridge port configuration data",
	{ attname="Bridge id pointer", length=2, setbycreate=true },
	{ attname="Port num", length=1, setbycreate=true },
	{ attname="TP type", length=1, setbycreate=true },
	{ attname="TP pointer", length=2, setbycreate=true },
	{ attname="Port priority", length=2, setbycreate=true },
	{ attname="Port path cost", length=2, setbycreate=true },
	{ attname="Port spanning tree ind", length=1, setbycreate=true },
	{ attname="Deprecated 1", length=1, setbycreate=true },
	{ attname="Deprecated 2", length=1, setbycreate=true },
	{ attname="Port MAC address", length=6, setbycreate=false },
	{ attname="Outbound TD pointer", length=2, setbycreate=false },
	{ attname="Inbound TD pointer", length=2, setbycreate=false },
    { attname="MAC learning depth", length=1, setbycreate=false},
    { attname="LASP ID pointer",length=2, setbycreate=false}},

[48] = { me_class_name = "MAC bridge port designation data",
	 { attname="Designated bridge root cost port", length=24, setbycreate=false },
	 { attname="Port state",                       length=1,  setbycreate=false }},

[49] = { me_class_name = "MAC bridge port filter table data",
	 { attname="MAC filter table", length=8, setbycreate=false }},

[50] = { me_class_name = "MAC bridge port bridge table data",
	 { attname="Bridge table", length=8, setbycreate=false}},

[51] = { me_class_name = "MAC Bridge PM History Data",
	 { attname="Interval end time",                   length=1, setbycreate=false },
	 { attname="Threshold data 1/2 id",               length=2, setbycreate=true  },
	 { attname="Bridge learning entry discard count", length=4, setbycreate=false }},

[52] = { me_class_name = "MAC Bridge Port PM History Data",
	 { attname="Interval end time",              length=1, setbycreate=false },
	 { attname="Threshold data 1/2 id",          length=2, setbycreate=true  },
	 { attname="Forwarded frame counter",        length=4, setbycreate=false },
	 { attname="Delay exceeded discard counter", length=4, setbycreate=false },
	 { attname="MTU exceeded discard counter",   length=4, setbycreate=false },
	 { attname="Received frame counter",         length=4, setbycreate=false },
	 { attname="Received and discarded counter", length=4, setbycreate=false }},

[53] = { me_class_name = "PPTP POTS UNI",
	 { attname="Administrative State", length=1, setbycreate=false },
	 { attname="Deprecated",           length=2, setbycreate=false },
	 { attname="ARC",                  length=1, setbycreate=false },
	 { attname="ARC Interval",         length=1, setbycreate=false },
	 { attname="Impendance",           length=1, setbycreate=false },
	 { attname="Transmission Path",    length=1, setbycreate=false },
	 { attname="RX Gain",              length=1, setbycreate=false },
	 { attname="TX Gain",              length=1, setbycreate=false },
	 { attname="Operational State",    length=1, setbycreate=false },
	 { attname="Hook State",           length=1, setbycreate=false },
	 { attname="POTS Holdover Time",   length=2, setbycreate=false },
	 { attname="Nominal Feed Voltage", length=1, setbycreate=false },
	 { attname="Loss Of Softswitch",   length=1, setbycreate=false }},

[55] = { me_class_name = "**TBD** Voice PM history data" },

[58] = { me_class_name = "Voice service profile",
	{ attname="Announcement type", length=1, setbycreate=true },
	{ attname="Jitter target", length=2, setbycreate=true },
	{ attname="Jitter buffer max", length=2, setbycreate=true },
	{ attname="Echo cancel ind", length=1, setbycreate=true },
	{ attname="PSTN protocol variant", length=2, setbycreate=true },
	{ attname="DTMF digit levels", length=2, setbycreate=true },
	{ attname="DTMF digit duration", length=2, setbycreate=true },
	{ attname="Hook flash minimum time", length=2, setbycreate=true },
	{ attname="Hook flash maximum time", length=2, setbycreate=true },
	{ attname="Tone pattern table", length=20, setbycreate=false },
	{ attname="Tone event table", length=7, setbycreate=false },
	{ attname="Ringing pattern table", length=5, setbycreate=false },
	{ attname="Ringing event table", length=7, setbycreate=false },
	{ attname="Network specific extensions pointer", length=2, setbycreate=true }},

[66] = { me_class_name = "**TBD** AAL2 SSCS protocol monitoring history data" },

[67] = { me_class_name = "IP port configuration data",
	 { attname="This attribute numbers the port", length=1, setbycreate=true  },
	 { attname="TP type",                         length=1, setbycreate=true  },
	 { attname="TP pointer",                      length=2, setbycreate=true  },
	 { attname="Port address",                    length=4, setbycreate=true  },
	 { attname="Port mask",                       length=4, setbycreate=true  },
	 { attname="Unnumbered",                      length=1, setbycreate=true  },
	 { attname="Administrative state",            length=1, setbycreate=true  },
	 { attname="Port state",                      length=1, setbycreate=false },
	 { attname="Allow remote access",             length=1, setbycreate=true  },
	 { attname="Router id pointer",               length=2, setbycreate=true  },
	 { attname="ARP pointer",                     length=2, setbycreate=true  },
	 { attname="Encapsulation method",            length=1, setbycreate=true  }},

[79] = { me_class_name = "MAC bridge port filter preassign table",
	 { attname="IPv4 multicast filtering",                length=1, setbycreate=false },
	 { attname="IPv6 multicast filtering",                length=1, setbycreate=false },
	 { attname="IPv4 broadcast filtering",                length=1, setbycreate=false },
	 { attname="RARP filtering",                          length=1, setbycreate=false },
	 { attname="IPX filtering",                           length=1, setbycreate=false },
	 { attname="NetBEUI filtering",                       length=1, setbycreate=false },
	 { attname="AppleTalk filtering",                     length=1, setbycreate=false },
	 { attname="Bridge management information filtering", length=1, setbycreate=false },
	 { attname="ARP filtering",                           length=1, setbycreate=false }},

[82] = { me_class_name = "PPTP Video UNI",
	 { attname="Administrative State", length=1, setbycreate=false },
	 { attname="Operational State",    length=1, setbycreate=false },
	 { attname="ARC",                  length=1, setbycreate=false },
	 { attname="ARC Interval",         length=1, setbycreate=false },
	 { attname="Power Control",        length=1, setbycreate=false }},

[84] = { me_class_name = "VLAN tagging filter data",
	 { attname="VLAN filter list",  length=24, setbycreate=true },
	 { attname="Forward operation", length=1,  setbycreate=true },
	 { attname="Number of entries", length=1,  setbycreate=true }},

[89] = { me_class_name = "Ethernet PM History Data 2",
	 { attname="Interval end time",            length=1, setbycreate=false },
	 { attname="Threshold data 1/2 id",        length=2, setbycreate=true  },
	 { attname="PPPoE filtered frame counter", length=4, setbycreate=false }},

[90] = { me_class_name = "PPTP Video ANI",
	 { attname="Administrative State",          length=1, setbycreate=false },
	 { attname="Operational State",             length=1, setbycreate=false },
	 { attname="ARC",                           length=1, setbycreate=false },
	 { attname="ARC Interval",                  length=1, setbycreate=false },
	 { attname="Frequency Range Low",           length=1, setbycreate=false },
	 { attname="Frequency Range High",          length=1, setbycreate=false },
	 { attname="Signal Capability",             length=1, setbycreate=false },
	 { attname="Optical Signal Level",          length=1, setbycreate=false },
	 { attname="Pilot Signal Level",            length=1, setbycreate=false },
	 { attname="Signal Level min",              length=1, setbycreate=false },
	 { attname="Signal Level max",              length=1, setbycreate=false },
	 { attname="Pilot Frequency",               length=4, setbycreate=false },
	 { attname="AGC Mode",                      length=1, setbycreate=false },
	 { attname="AGC Setting",                   length=1, setbycreate=false },
	 { attname="Video Lower Optical Threshold", length=1, setbycreate=false },
	 { attname="Video Upper Optical Threshold", length=1, setbycreate=false }},

[91] = { me_class_name = "PPTP IEEE 802.11 UNI",
	 { attname="Administrative State", length=1,  setbycreate=false },
	 { attname="Operational State",    length=1,  setbycreate=false },
	 { attname="Data Rate TX",         length=8,  setbycreate=false },
	 { attname="Data Rate RX",         length=8,  setbycreate=false },
	 { attname="TX Pwr Level",         length=16, setbycreate=false },
	 { attname="ARC",                  length=1,  setbycreate=false },
	 { attname="ARC Intvl",            length=1,  setbycreate=false }},

[92] = { me_class_name = "IEEE 802.11 station management data 1"},

[93] = { me_class_name = "IEEE 802.11 station management data 2"},

[94] = { me_class_name = "IEEE 802.11 general purpose object"},

[95] = { me_class_name = "IEEE 802.11 MAC and PHY operation and antenna data"},

[96] = { me_class_name = "IEEE 802.11 performance monitoring history data"},

[97] = { me_class_name = "IEEE 802.11 PHY FHSS DSSS IR tables"},

[98] = { me_class_name = "Physical path termination point xDSL UNI part 1"},

[99] = { me_class_name = "Physical path termination point xDSL UNI part 2"},

[130] = { me_class_name = "802.1P Mapper Service Profile",
	  { attname="TP Pointer",                                length=2,  setbycreate=true  },
	  { attname="Interwork TP pointer for P-bit priority 0", length=2,  setbycreate=true  },
	  { attname="Interwork TP pointer for P-bit priority 1", length=2,  setbycreate=true  },
	  { attname="Interwork TP pointer for P-bit priority 2", length=2,  setbycreate=true  },
	  { attname="Interwork TP pointer for P-bit priority 3", length=2,  setbycreate=true  },
	  { attname="Interwork TP pointer for P-bit priority 4", length=2,  setbycreate=true  },
	  { attname="Interwork TP pointer for P-bit priority 5", length=2,  setbycreate=true  },
	  { attname="Interwork TP pointer for P-bit priority 6", length=2,  setbycreate=true  },
	  { attname="Interwork TP pointer for P-bit priority 7", length=2,  setbycreate=true  },
	  { attname="Unmarked frame option",                     length=1,  setbycreate=true  },
	  { attname="DSCP to P-bit mapping",                     length=24, setbycreate=false },
	  { attname="Default P-bit marking",                     length=1,  setbycreate=true  },
	  { attname="TP Type",                                   length=1,  setbycreate=true  }},

[131] = { me_class_name = "OLT-G",
	  { attname="OLT vendor ID",           length=4,  setbycreate=false },
	  { attname="Equipment ID",            length=20, setbycreate=false },
	  { attname="Version",                 length=14, setbycreate=false },
	  { attname="Time of day information", length=14, setbycreate=false }},

[132] = { me_class_name = "**TBD** Multicast interworking VCC termination point" },

[133] = { me_class_name = "ONT Power Shedding",
	  { attname="Restore power timer reset interval",    length=2, setbycreate=false },
	  { attname="Data class shedding interval",          length=2, setbycreate=false },
	  { attname="Voice class shedding interval",         length=2, setbycreate=false },
	  { attname="Video overlay class shedding interval", length=2, setbycreate=false },
	  { attname="Video return class shedding interval",  length=2, setbycreate=false },
	  { attname="DSL class shedding interval",           length=2, setbycreate=false },
	  { attname="ATM class shedding interval",           length=2, setbycreate=false },
	  { attname="CES class shedding interval",           length=2, setbycreate=false },
	  { attname="Frame class shedding interval",         length=2, setbycreate=false },
	  { attname="SONET class shedding interval",         length=2, setbycreate=false },
	  { attname="Shedding status",                       length=2, setbycreate=false }},

[134] = { me_class_name = "IP host config data",
	{ attname="IP options", length=1, setbycreate=false },
	{ attname="MAC address", length=6, setbycreate=false },
	{ attname="Ont identifier", length=25, setbycreate=false },
	{ attname="IP address", length=4, setbycreate=false },
	{ attname="Mask", length=4, setbycreate=false },
	{ attname="Gateway", length=4, setbycreate=false },
	{ attname="Primary DNS", length=4, setbycreate=false },
	{ attname="Secondary DNS", length=4, setbycreate=false },
	{ attname="Current address", length=4, setbycreate=false },
	{ attname="Current mask", length=4, setbycreate=false },
	{ attname="Current gateway", length=4, setbycreate=false },
	{ attname="Current primary DNS", length=4, setbycreate=false },
	{ attname="Current secondary DNS", length=4, setbycreate=false },
	{ attname="Domain name", length=25, setbycreate=false },
	{ attname="Host name", length=25, setbycreate=false },
	{ attname="Relay Agent Options", length=2, setbycreate=false }},

[135] = { me_class_name = "IP Host Performance Monitoring History Data",
        { attname = "Interval end time", length = 1, setbycreate = false },
        { attname = "Threshold data 1/2 ID", length = 2, setbycreate = true },
        { attname = "ICMP errors", length = 4, setbycreate = false },
        { attname = "DNS errors", length = 4, setbycreate = false },
        { attname = "DHCP timeouts", length = 2, setbycreate = false },
        { attname = "IP address conflict", length = 2, setbycreate = false },
        { attname = "Out of memory", length = 2, setbycreate = false },
        { attname = "Internal error", length = 2, setbycreate = false }},

[136] = { me_class_name = "TCP/UDP config data",
	{ attname="Port ID", length=2, setbycreate=true },
	{ attname="Protocol", length=1, setbycreate=true },
	{ attname="TOS/diffserv field", length=1, setbycreate=true },
	{ attname="IP host pointer", length=2, setbycreate=true }},

[137] = { me_class_name = "Network address",
	  { attname="Security pointer", length=2, setbycreate=true },
	  { attname="Address pointer",  length=2, setbycreate=true }},

[138] = { me_class_name = "VoIP config data",
	{ attname="Available signalling protocols", length=1, setbycreate=false },
	{ attname="Signalling protocol used", length=1, setbycreate=false },
	{ attname="Available VoIP configuration methods", length=4, setbycreate=false },
	{ attname="VoIP configuration method used", length=1, setbycreate=false },
	{ attname="VoIP configuration address pointer", length=2, setbycreate=false },
	{ attname="VoIP configuration state", length=1, setbycreate=false },
	{ attname="Retrieve profile", length=1, setbycreate=false },
	{ attname="Profile version", length=25, setbycreate=false }},

[139] = { me_class_name = "VoIP voice CTP",
	{ attname="User protocol pointer", length=2, setbycreate=true },
	{ attname="PPTP pointer", length=2, setbycreate=true },
	{ attname="VoIP media profile pointer", length=2, setbycreate=true },
	{ attname="Signalling code", length=1, setbycreate=true }},

[141] = { me_class_name = "VoIP line status",
	{ attname="voip codec used", length=2, setbycreate=false },
	{ attname="voip voice server status", length=1, setbycreate=false },
	{ attname="voip port session type", length=1, setbycreate=false },
	{ attname="voip call 1 packetperiod", length=2, setbycreate=false },
	{ attname="voip call 2 packetperiod", length=2, setbycreate=false },
	{ attname="voip call 1 dest addr", length=25, setbycreate=false },
	{ attname="voip call 2 dest addr", length=25, setbycreate=false },
	{ attname="Voip line state:", length=1, setbycreate=false },
	{ attname="Emergency call status:", length=1, setbycreate=false }},

[142] = { me_class_name = "VoIP media profile",
	{ attname="Fax mode", length=1, setbycreate=true }, -- 1
	{ attname="Voice service profile pointer", length=2, setbycreate=true }, -- 2
	{ attname="Codec selection (1st order)", length=1, setbycreate=true }, -- 3
	{ attname="Packet period selection (1st order)", length=1, setbycreate=true }, -- 4
	{ attname="Silence suppression (1st order)", length=1, setbycreate=true }, -- 5
	{ attname="Codec selection (2nd order)", length=1, setbycreate=true }, -- 6
	{ attname="Packet period selection (2nd order)", length=1, setbycreate=true }, -- 7
	{ attname="Silence suppression (2nd order)", length=1, setbycreate=true }, -- 8
	{ attname="Codec selection (3rd order)", length=1, setbycreate=true }, -- 9
	{ attname="Packet period selection (3rd order)", length=1, setbycreate=true }, -- 10
	{ attname="Silence suppression (4rd order)", length=1, setbycreate=true }, -- 11
	{ attname="Codec selection (4rd order)", length=1, setbycreate=true }, -- 12
	{ attname="Packet period selection (4rd order)", length=1, setbycreate=true }, -- 13
	{ attname="Silence suppression (4rd order)", length=1, setbycreate=true }, -- 14
	{ attname="OOB DTMF", length=1, setbycreate=true }, -- 15
	{ attname="RTP profile pointer", length=2, setbycreate=true }}, -- 16

[143] = { me_class_name = "RTP profile data",
	{ attname="Local port min", length=2, setbycreate=true },
	{ attname="Local port max", length=2, setbycreate=true },
	{ attname="DSCP mark", length=1, setbycreate=true },
	{ attname="Piggyback events", length=1, setbycreate=true },
	{ attname="Tone events", length=1, setbycreate=true },
	{ attname="DTMF events", length=1, setbycreate=true },
	{ attname="CAS events", length=1, setbycreate=true },
	{ attname="IP host config pointer", length=2, setbycreate=false }},

[145] = { me_class_name = "Network dial plan table",
    {attname="Dial plan number", length=2, setbycreate=false},
    {attname="Dial plan table max size", length=2, setbycreate=true},
    {attname="Critical dial timeout", length=2, setbycreate=true},
    {attname="Partial dial timeout", length=2, setbycreate=true},
    {attname="Dial plan format", length=1, setbycreate=true},
    {attname="Dial plan table", length=30, setbycreate=false}},

[148] = { me_class_name = "Authentication security method",
	{ attname="Validation scheme", length=1, setbycreate=false },
	{ attname="Username 1", length=25, setbycreate=false },
	{ attname="Password", length=25, setbycreate=false },
	{ attname="Realm", length=25, setbycreate=false },
	{ attname="Username 2", length=25, setbycreate=false }},

[150] = { me_class_name = "SIP agent config data",
	{ attname="Proxy server address pointer", length=2, setbycreate=true},
	{ attname="Outbound proxy address pointer", length=2, setbycreate=true},
	{ attname="Primary SIP DNS", length=4, setbycreate=true},
	{ attname="Secondary SIP DNS", length=4, setbycreate=true},
	{ attname="TCP/UDP pointer", length=2, setbycreate=false},
	{ attname="SIP reg exp time", length=4, setbycreate=false},
	{ attname="SIP rereg head start time", length=4, setbycreate=false},
	{ attname="Host part URI", length=2, setbycreate=true},
	{ attname="SIP status", length=1, setbycreate=false},
	{ attname="SIP registrar", length=2, setbycreate=true},
	{ attname="Softswitch", length=4, setbycreate=true},
	{ attname="SIP response table", length=5, setbycreate=false},
	{ attname="SIP option transmit control", length=1, setbycreate=true},
	{ attname="SIP URI format", length=1, setbycreate=true},
	{ attname="Redundant SIP agent pointer", length=2, setbycreate=true }},

[153] = { me_class_name = "SIP user data",
	{ attname="SIP agent pointer", length=2, setbycreate=true}, -- 1
	{ attname="User part AOR", length=2, setbycreate=true }, -- 2
	{ attname="SIP display name", length=25, setbycreate=false }, -- 3
	{ attname="Username and password", length=2, setbycreate=true }, -- 4
	{ attname="Voicemail server SIP URI", length=2, setbycreate=true }, -- 5
	{ attname="Voicemail subscription expiration time", length=4, setbycreate=true }, -- 6
	{ attname="Network dial plan pointer", length=2, setbycreate=true }, -- 7
	{ attname="Application services profile pointer", length=2, setbycreate=true }, -- 8
	{ attname="Feature code pointer", length=2, setbycreate=true }, -- 9
	{ attname="PPTP pointer", length=2, setbycreate=true }, -- 10
	{ attname="Release timer", length=1, setbycreate=false }, -- 11
	{ attname="ROH timer", length=1, setbycreate=false }}, -- 12

[157] = { me_class_name = "Large string",
	{ attname="Number of parts", length=1, setbycreate=false}}, -- 1

[158] = { me_class_name = "ONT remote debug",
	  { attname="Command format", length=1,  setbycreate=false },
	  { attname="Command",        length=25, setbycreate=false },
	  { attname="Reply table",    length=4,  setbycreate=false }},

[159] = { me_class_name = "Equipment protection profile",
	  { attname="Protect slot 1,protect slot 2",     length=2, setbycreate=true  },
	  { attname="working slot 1...8",                length=8, setbycreate=true  },
	  { attname="Protect status 1,protect status 2", length=2, setbycreate=false },
	  { attname="Revertive ind",                     length=1, setbycreate=true  },
	  { attname="Wait to restore time",              length=1, setbycreate=true  }},

[160] = { me_class_name = "Equipment extension package",
	  { attname="Environmental sense",    length=2, setbycreate=false },
	  { attname="Contact closure output", length=2, setbycreate=false }},

[171] = { me_class_name = "Extended VLAN tagging operation configuration data",
	  { attname="Association type",                                     length=1,  setbycreate=true  },
	  { attname="Received frame VLAN tagging operation table max size", length=2,  setbycreate=false },
	  { attname="Input TPID",                                           length=2,  setbycreate=false },
	  { attname="Output TPID",                                          length=2,  setbycreate=false },
	  { attname="Downstream mode",                                      length=1,  setbycreate=false },
	  { attname="Received frame VLAN tagging operation table",          length=16, setbycreate=false },
	  { attname="Associated ME pointer",                                length=2,  setbycreate=true  },
	  { attname="DSCP to P-bit mapping",                                length=24, setbycreate=false }},

[240] = { me_class_name = "ONT System MGMT" },

[253] = { me_class_name = "Loop detect",
	  { attname="Admin State",         length=1, setbycreate=false },
	  { attname="ARC",                 length=1, setbycreate=false },
	  { attname="ARC Interval",        length=1, setbycreate=false },
	  { attname="Eth Loop Detect Cfg", length=1, setbycreate=false }},

[256] = { me_class_name = "ONT-G",
	{ attname="Vendor ID", length=4, setbycreate=false },
	{ attname="Version", length=14, setbycreate=false },
	{ attname="Serial number", length=8, setbycreate=false },
	{ attname="Traffic management option", length=1, setbycreate=false },
	{ attname="Deprecated", length=1, setbycreate=false },
	{ attname="Battery backup", length=1, setbycreate=false },
	{ attname="Administrative state", length=1, setbycreate=false },
	{ attname="Operational state", length=1, setbycreate=false },
	{ attname="ONU survival time", length=1, setbycreate=false },
	{ attname="Logical ONU ID", length=24, setbycreate=false },
	{ attname="Logical password", length=12, setbycreate=false },
	{ attname="Credentials status", length=1, setbycreate=false },
	{ attname="Extended TC-layer options", length=2, setbycreate=false }},

[257] = { me_class_name = "ONT2-G",
	{ attname="Equipment id", length=20, setbycreate=false },
	{ attname="OMCC version", length=1, setbycreate=false },
	{ attname="Vendor product code", length=2, setbycreate=false },
	{ attname="Security capability", length=1, setbycreate=false },
	{ attname="Security mode", length=1, setbycreate=false },
	{ attname="Total priority queue number", length=2, setbycreate=false },
	{ attname="Total traffic scheduler number", length=1, setbycreate=false },
	{ attname="Deprecated", length=1, setbycreate=false },
	{ attname="Total GEM port-ID number", length=2, setbycreate=false },
	{ attname="SysUp Time", length=4, setbycreate=false },
	{ attname="Connectivity capability", length=2, setbycreate=false },
	{ attname="Current connectivity mode", length=1, setbycreate=false },
	{ attname="QoS configuration flexibility", length=2, setbycreate=false },
	{ attname="Priority queue scale factor", length=2, setbycreate=false }},

[261] = { me_class_name = "PON TC adapter-G - Doesn't documented at ITU-T file G.984.4",
	{ attname="Not_identified", length=4, setbycreate=false },
	{ attname="Not_identified", length=4, setbycreate=false },
	{ attname="Not_identified", length=4, setbycreate=false },
	{ attname="Not_identified", length=4, setbycreate=false },
	{ attname="Not_identified", length=4, setbycreate=false },
	{ attname="Not_identified", length=4, setbycreate=false }},

[262] = { me_class_name = "T-CONT",
	  { attname="Alloc-id",       length=2, setbycreate=false },
	  { attname="Mode indicator", length=1, setbycreate=false },
	  { attname="Policy",         length=1, setbycreate=false }},

[263] = { me_class_name = "ANI-G",
	  { attname="SR indication",                  length=1, setbycreate=false },
	  { attname="Total T-CONT number",            length=2, setbycreate=false },
	  { attname="GEM block length",               length=2, setbycreate=false },
	  { attname="Piggyback DBA reporting",        length=1, setbycreate=false },
	  { attname="Whole ONT DBA reporting",        length=1, setbycreate=false },
	  { attname="SF threshold",                   length=1, setbycreate=false },
	  { attname="SD threshold",                   length=1, setbycreate=false },
	  { attname="ARC",                            length=1, setbycreate=false },
	  { attname="ARC interval",                   length=1, setbycreate=false },
	  { attname="Optical signal level",           length=2, setbycreate=false },
	  { attname="Lower optical threshold",        length=1, setbycreate=false },
	  { attname="Upper optical threshold",        length=1, setbycreate=false },
	  { attname="ONT response time",              length=2, setbycreate=false },
	  { attname="Transmit optical level",         length=2, setbycreate=false },
	  { attname="Lower transmit power threshold", length=1, setbycreate=false },
	  { attname="Upper transmit power threshold", length=1, setbycreate=false }},

[264] = { me_class_name = "UNI-G",
	{ attname="Deprecated", length=2, setbycreate=false },
	{ attname="Administrative state", length=1, setbycreate=false },
	{ attname="Management capability", length=1, setbycreate=false },
	{ attname="Non-OMCI management identifier", length=2, setbycreate=false },
	{ attname="Relay agent options", length=2, setbycreate=false}},

[266] = { me_class_name = "GEM interworking Termination Point",
	  { attname="GEM port network CTP connectivity pointer", length=2, setbycreate=true  },
	  { attname="Interworking option",                       length=1, setbycreate=true  },
	  { attname="Service profile pointer",                   length=2, setbycreate=true  },
	  { attname="Interworking termination point pointer",    length=2, setbycreate=true  },
	  { attname="PPTP counter",                              length=1, setbycreate=false },
	  { attname="Operational state",                         length=1, setbycreate=false },
	  { attname="GAL profile pointer",                       length=2, setbycreate=true  },
	  { attname="GAL loopback configuration",                length=1, setbycreate=false }},

[267] = { me_class_name = "GEM Port PM History Data",
	{ attname="Interval end time", length=1, setbycreate=false },
	{ attname="Threshold data 1/2 id", length=2, setbycreate=true },
	{ attname="Lost packets", length=4, setbycreate=false },
	{ attname="Misinserted packets", length=4, setbycreate=false },
	{ attname="Received packets", length=5, setbycreate=false },
	{ attname="Received blocks", length=5, setbycreate=false },
	{ attname="Transmitted blocks", length=5, setbycreate=false },
	{ attname="Impaired blocks", length=4, setbycreate=false },
	{ attname="Transmitted packets", length=5, setbycreate=false }},

[268] = { me_class_name = "GEM Port Network CTP",
	  { attname="Port id value",                           length=2, setbycreate=true  },
	  { attname="T-CONT pointer",                          length=2, setbycreate=true  },
	  { attname="Direction",                               length=1, setbycreate=true  },
	  { attname="Traffic management pointer for upstream", length=2, setbycreate=true  },
	  { attname="Traffic descriptor profile pointer",      length=2, setbycreate=true  },
	  { attname="UNI counter",                             length=1, setbycreate=false },
	  { attname="Priority queue pointer for downstream",   length=2, setbycreate=true  },
	  { attname="Encryption state",                        length=1, setbycreate=false }},

[271] = { me_class_name = "GAL TDM profile",
	  { attname="GEM frame loss integration period", length=2, setbycreate=true }},

[272] = { me_class_name = "GAL Ethernet profile",
	  { attname="Maximum GEM payload size",          length=2, setbycreate=true }},

[273] = { me_class_name = "Threshold Data 1",
	  { attname="Threshold value 1", length=4, setbycreate=true },
	  { attname="Threshold value 2", length=4, setbycreate=true },
	  { attname="Threshold value 3", length=4, setbycreate=true },
	  { attname="Threshold value 4", length=4, setbycreate=true },
	  { attname="Threshold value 5", length=4, setbycreate=true },
	  { attname="Threshold value 6", length=4, setbycreate=true },
	  { attname="Threshold value 7", length=4, setbycreate=true }},

[274] = { me_class_name = "Threshold Data 2",
	  { attname="Threshold value 8",  length=4, setbycreate=true },
	  { attname="Threshold value 9",  length=4, setbycreate=true },
	  { attname="Threshold value 10", length=4, setbycreate=true },
	  { attname="Threshold value 11", length=4, setbycreate=true },
	  { attname="Threshold value 12", length=4, setbycreate=true },
	  { attname="Threshold value 13", length=4, setbycreate=true },
	  { attname="Threshold value 14", length=4, setbycreate=true }},

[275] = { me_class_name = "GAL TDM PM History Data",
	  { attname="Interval end time",     length=1, setbycreate=false },
	  { attname="Threshold data 1/2 id", length=2, setbycreate=true  },
	  { attname="GEM frame loss",        length=4, setbycreate=false },
	  { attname="Buffer underflows",     length=4, setbycreate=false },
	  { attname="Buffer overflows",      length=4, setbycreate=false }},

[276] = { me_class_name = "GAL Ethernet PM History Data",
	  { attname="Interval end time",     length=1, setbycreate=false },
	  { attname="Threshold data 1/2 id", length=2, setbycreate=true  },
	  { attname="Discarded frames",      length=4, setbycreate=false }},

[277] = { me_class_name = "Priority queue-G",
	{attname="Queue Configuration Option", length=1, setbycreate=false},
	{attname="Maximum Queue Size", length=2, setbycreate=false},
	{attname="Allocated Queue Size", length=2, setbycreate=false},
	{attname="Discard-block Counter Reset Interval",length=2,  setbycreate=false},
	{attname="Threshold Value For Discarded Blocks Due To Buffer Overflow",	length=2,  setbycreate=false},
	{attname="Related Port", length=4,  setbycreate=false},
	{attname="Traffic Scheduler-G Pointer", length=2, setbycreate=false},
	{attname="Weight", length=1, setbycreate=false},
	{attname="Back Pressure Operation", length=2, setbycreate=false},
	{attname="Back Pressure Time", length=4, setbycreate=false},
	{attname="Back Pressure Occur Queue Threshold",	length=2, setbycreate=false},
	{attname="Back Pressure Clear Queue Threshold",	length=2, setbycreate=false},
    {attname="Packet drop queue thresholds", length=8, setbycreate=false},
    {attname="Packet drop max_p", length=2, setbycreate=false},
    {attname="Queue drop w_q", length=1, setbycreate=false},
    {attname="Drop precedence colour marking", length=1, setbycreate=false}},

[278] = { me_class_name = "Traffic Scheduler-G",
	  { attname="TCONT pointer",        length=2, setbycreate=false },
	  { attname="traffic shed pointer", length=2, setbycreate=false },
	  { attname="policy",               length=1, setbycreate=false },
	  { attname="priority/weight",      length=1, setbycreate=false }},

[279] = { me_class_name = "Protection data",
	  { attname="Working ANI-G pointer",    length=2, setbycreate=false },
	  { attname="Protection ANI-G pointer", length=2, setbycreate=false },
	  { attname="Protection type",          length=2, setbycreate=false },
	  { attname="Revertive ind",            length=1, setbycreate=false },
	  { attname="Wait to restore time",     length=1, setbycreate=false },
	  { attname="Switching guard time",     length=2, setbycreate=false }},

[280] = { me_class_name = "Traffic descriptor",
	  { attname="CIR",                    length=4, setbycreate=false },
	  { attname="PIR",                    length=4, setbycreate=false },
	  { attname="CBS",                    length=4, setbycreate=false },
	  { attname="PBS",                    length=4, setbycreate=false },
	  { attname="Colour Mode",            length=1, setbycreate=false },
	  { attname="Ingress Colour Marking", length=1, setbycreate=false },
	  { attname="Egress Colour Marking",  length=1, setbycreate=false },
	  { attname="Meter Type",             length=1, setbycreate=false }},

[281] = { me_class_name = "Multicast GEM interworking termination point",
	{ attname="GEM port network CTP connectivity pointer", length=2, setbycreate=true },
	{ attname="Interworking option", length=1, setbycreate=true },
	{ attname="Service profile pointer", length=2, setbycreate=true },
    { attname="Not used 1", length=2, setbycreate=true},
	{ attname="PPTP counter", length=1, setbycreate=false },
	{ attname="Operational state", length=1, setbycreate=false },
	{ attname="GAL profile pointer", length=2, setbycreate=true },
	{ attname="Not used 2", length=1, setbycreate=true },
	{ attname="IPv4 multicast address table", length=12, setbycreate=false },
    { attname="IPv6 multicast address table", length=24, setbycreate=false }},

[287] = { me_class_name = "OMCI",
	  { attname="ME Type Table",      length=2, setbycreate=false },
	  { attname="Message Type Table", length=2, setbycreate=false }},

[290] = { me_class_name = "Dot1X Port Extension Package",
	  { attname="Dot1x Enable",                         length=1, setbycreate=false },
	  { attname="Action Register",                      length=1, setbycreate=false },
	  { attname="Authenticator PAE State",              length=1, setbycreate=false },
	  { attname="Backend Authentication State",         length=1, setbycreate=false },
	  { attname="Admin Controlled Directions",          length=1, setbycreate=false },
	  { attname="Operational Controlled Directions",    length=1, setbycreate=false },
	  { attname="Authenticator Controlled Port Status", length=1, setbycreate=false },
	  { attname="Quiet Period",                         length=2, setbycreate=false },
	  { attname="Server Timeout Period",                length=2, setbycreate=false },
	  { attname="Reauthentication Period",              length=2, setbycreate=false },
	  { attname="Reauthentication Enabled",             length=1, setbycreate=false },
	  { attname="Key transmission Enabled",             length=1, setbycreate=false }},

[291] = { me_class_name = "Dot1X configuration profile",
	{ attname="Circuit ID prefix", length=2, setbycreate=false }, -- 1
	{ attname="Fallback policy", length=1, setbycreate=false }, -- 2
	{ attname="Auth server 1", length=2, setbycreate=false }, -- 3
	{ attname="Shared secret auth1", length=25, setbycreate=false }, -- 4
	{ attname="Auth server 2", length=2, setbycreate=false }, -- 5
	{ attname="Shared secret auth2", length=25, setbycreate=false }, -- 6
	{ attname="Auth server 3", length=2, setbycreate=false }, -- 7
	{ attname="Shared secret auth3", length=25, setbycreate=false }, -- 8
	{ attname="OLT proxy address", length=4, setbycreate=false }}, -- 9

[296] = { me_class_name = "Ethernet PM History Data 3",
	  { attname="Interval End Time",           length=1, setbycreate=false },
	  { attname="Threshold Data 1/2 Id",       length=2, setbycreate=true  },
	  { attname="Drop events",                 length=4, setbycreate=false },
	  { attname="Octets",                      length=4, setbycreate=false },
	  { attname="Packets",                     length=4, setbycreate=false },
	  { attname="Broadcast Packets",           length=4, setbycreate=false },
	  { attname="Multicast Packets",           length=4, setbycreate=false },
	  { attname="Undersize Packets",           length=4, setbycreate=false },
	  { attname="Fragments",                   length=4, setbycreate=false },
	  { attname="Jabbers",                     length=4, setbycreate=false },
	  { attname="Packets 64 Octets",           length=4, setbycreate=false },
	  { attname="Packets 65 to 127 Octets",    length=4, setbycreate=false },
	  { attname="Packets 128 to 255 Octets",   length=4, setbycreate=false },
	  { attname="Packets 256 to 511 Octets",   length=4, setbycreate=false },
	  { attname="Packets 512 to 1023 Octets",  length=4, setbycreate=false },
	  { attname="Packets 1024 to 1518 Octets", length=4, setbycreate=false }},

[297] = { me_class_name = "Port mapping package-G",
	  { attname="Max ports",   length=1, setbycreate=false  },
	  { attname="Port list 1", length=16, setbycreate=false },
	  { attname="Port list 2", length=16, setbycreate=false },
	  { attname="Port list 3", length=16, setbycreate=false },
	  { attname="Port list 4", length=16, setbycreate=false },
	  { attname="Port list 5", length=16, setbycreate=false },
	  { attname="Port list 6", length=16, setbycreate=false },
	  { attname="Port list 7", length=16, setbycreate=false },
	  { attname="Port list 8", length=16, setbycreate=false }},

[309] = { me_class_name = "Multicast operations profile",
	{ attname="IGMP version", length=1, setbycreate=true },
	{ attname="IGMP function", length=1, setbycreate=true },
	{ attname="Immediate leave", length=1, setbycreate=true },
	{ attname="Upstream IGMP TCI", length=2, setbycreate=true },
	{ attname="Upstream IGMP tag control", length=1, setbycreate=true },
	{ attname="Upstream IGMP rate", length=4, setbycreate=true },
	{ attname="Dynamic access control list table", length=24, setbycreate=false },
	{ attname="Static access control list table", length=24, setbycreate=false },
	{ attname="Lost groups list table", length=10, setbycreate=false },
	{ attname="Robustness", length=1, setbycreate=true },
	{ attname="Querier IP address", length=4, setbycreate=true },
	{ attname="Query interval", length=4, setbycreate=true },
	{ attname="Query max response time", length=4, setbycreate=true },
	{ attname="Last member query interval", length=4, setbycreate=false },
    { attname="Unauthorized join request behaviour", length=1, setbycreate=false},
    { attname="Downstream IGMP and multicast TCI", length=3, setbycreate=false}},

[310] = { me_class_name = "Multicast subscriber config info",
	  { attname="ME type",                              length=1, setbycreate=true },
	  { attname="Multicast operations profile pointer", length=2, setbycreate=true },
	  { attname="Max simultaneous groups",              length=2, setbycreate=true },
	  { attname="Max multicast bandwidth",              length=4, setbycreate=true },
	  { attname="Bandwidth enforcement",                length=1, setbycreate=true }},

[311] = { me_class_name = "Multicast Subscriber Monitor",
	  { attname="ME type",                     length=1,  setbycreate=true  },
	  { attname="Current multicast bandwidth", length=4,  setbycreate=false },
	  { attname="Max Join messages counter",   length=4,  setbycreate=false },
	  { attname="Bandwidth exceeded counter:", length=4,  setbycreate=false },
	  { attname="Active group list table",     length=24, setbycreate=false }},

[312] = { me_class_name = "FEC PM History Data",
	  { attname="Interval end time",        length=1, setbycreate=false },
	  { attname="Threshold data 1/2 id",    length=2, setbycreate=true  },
	  { attname="Corrected bytes",          length=4, setbycreate=false },
	  { attname="Corrected code words",     length=4, setbycreate=false },
	  { attname="Uncorrectable code words", length=4, setbycreate=false },
	  { attname="Total code words",         length=4, setbycreate=false },
	  { attname="FEC seconds",              length=2, setbycreate=false }},

[318] = { me_class_name = "File transfer controller",
	{ attname="Supported transfer protocols", length=2, setbycreate=false },
	{ attname="File type", length=2, setbycreate=false },
	{ attname="File instance", length=2, setbycreate=false },
	{ attname="Local file name pointer", length=2, setbycreate=false },
	{ attname="Network address pointer", length=2, setbycreate=false },
	{ attname="File transfer trigger", length=1, setbycreate=false },
	{ attname="File transfer status", length=1, setbycreate=false },
	{ attname="GEM IWTP pointer", length=2, setbycreate=false },
	{ attname="Undersize Packets", length=2, setbycreate=false },
	{ attname="VLAN", length=2, setbycreate=false },
	{ attname="File size", length=4, setbycreate=false },
	{ attname="Directory listing table", length=25, setbycreate=false }},

[321] = { me_class_name = "Ethernet Frame PM History Data DS",
	  { attname="Interval End Time",           length=1, setbycreate=false },
	  { attname="Threshold Data 1/2 Id",       length=2, setbycreate=true  },
	  { attname="Drop events",                 length=4, setbycreate=false },
	  { attname="Octets",                      length=4, setbycreate=false },
	  { attname="Packets",                     length=4, setbycreate=false },
	  { attname="Broadcast Packets",           length=4, setbycreate=false },
	  { attname="Multicast Packets",           length=4, setbycreate=false },
	  { attname="CRC Errored Packets",         length=4, setbycreate=false },
	  { attname="Undersize Packets",           length=4, setbycreate=false },
	  { attname="Oversize Packets",            length=4, setbycreate=false },
	  { attname="Packets 64 Octets",           length=4, setbycreate=false },
	  { attname="Packets 65 to 127 Octets",    length=4, setbycreate=false },
	  { attname="Packets 128 to 255 Octets",   length=4, setbycreate=false },
	  { attname="Packets 256 to 511 Octets",   length=4, setbycreate=false },
	  { attname="Packets 512 to 1023 Octets",  length=4, setbycreate=false },
	  { attname="Packets 1024 to 1518 Octets", length=4, setbycreate=false }},

[322] = { me_class_name = "Ethernet Frame PM History Data US",
	  { attname="Interval End Time",           length=1, setbycreate=false },
	  { attname="Threshold Data 1/2 Id",       length=2, setbycreate=true  },
	  { attname="Drop events",                 length=4, setbycreate=false },
	  { attname="Octets",                      length=4, setbycreate=false },
	  { attname="Packets",                     length=4, setbycreate=false },
	  { attname="Broadcast Packets",           length=4, setbycreate=false },
	  { attname="Multicast Packets",           length=4, setbycreate=false },
	  { attname="CRC Errored Packets",         length=4, setbycreate=false },
	  { attname="Undersize Packets",           length=4, setbycreate=false },
	  { attname="Oversize Packets",            length=4, setbycreate=false },
	  { attname="Packets 64 Octets",           length=4, setbycreate=false },
	  { attname="Packets 65 to 127 Octets",    length=4, setbycreate=false },
	  { attname="Packets 128 to 255 Octets",   length=4, setbycreate=false },
	  { attname="Packets 256 to 511 Octets",   length=4, setbycreate=false },
	  { attname="Packets 512 to 1023 Octets",  length=4, setbycreate=false },
	  { attname="Packets 1024 to 1518 Octets", length=4, setbycreate=false }},

[329] = { me_class_name = "Virtual Ethernet interface point",
	  { attname="Administrative state", length=1,  setbycreate=false },
	  { attname="Operational state",    length=1,  setbycreate=false },
	  { attname="Interdomain name",     length=25, setbycreate=false },
	  { attname="TCP/UDP pointer",      length=2,  setbycreate=false },
	  { attname="IANA assigned port",   length=2,  setbycreate=false }},

[332] = { me_class_name = "Enhanced security control",
        {attname="OLT crypto capabilities", length=16, setbycreate=false},
        {attname="OLT random challenge table", length=17, setbycreate=false},
        {attname="OLT challenge status", length=1, setbycreate=false},
        {attname="ONU selected crypto capabilities", length=1, setbycreate=false},
        {attname="ONU random challenge table", length=16, setbycreate=false},
        {attname="ONU authentication result table", length=16, setbycreate=false},
        {attname="OLT authentication result table", length=17, setbycreate=false},
        {attname="OLT result status", length=1, setbycreate=false},
        {attname="ONU authentication status", length=1, setbycreate=false},
        {attname="Master session key name", length=16, setbycreate=false},
        {attname="Broadcast key table", length=18, setbycreate=false},
        {attname= "Effective key length", length=2, setbycreate=false}},

[334] = { me_class_name = "Ethernet frame extended PM",
	  { attname="Interval end time",                    length=1, setbycreate=false },
	  { attname="Control Block: Threshold data 1/2 ID", length=2, setbycreate=true  },
	  { attname="Control Block: Parent ME class",       length=2, setbycreate=true  },
	  { attname="Control Block: Parent ME instance",    length=2, setbycreate=true  },
	  { attname="Control Block: Accumulation disable",  length=2, setbycreate=true  },
	  { attname="Control Block: TCA disable",           length=2, setbycreate=true  },
	  { attname="Control Block: Control fields",        length=2, setbycreate=true  },
	  { attname="Control Block: TCI",                   length=2, setbycreate=true  },
	  { attname="Control Block: Reserved",              length=2, setbycreate=true  },
	  { attname="Drop events",                          length=4, setbycreate=false },
	  { attname="Octets",                               length=4, setbycreate=false },
	  { attname="Frames",                               length=4, setbycreate=false },
	  { attname="Broadcast frames",                     length=4, setbycreate=false },
	  { attname="Multicast frames",                     length=4, setbycreate=false },
	  { attname="CRC errored frames",                   length=4, setbycreate=false },
	  { attname="Undersize frames",                     length=4, setbycreate=false },
	  { attname="Oversize frames",                      length=4, setbycreate=false },
	  { attname="Frames 64 octets",                     length=4, setbycreate=false },
	  { attname="Frames 65 to 127 octets",              length=4, setbycreate=false },
	  { attname="Frames 128 to 255 octets",             length=4, setbycreate=false },
	  { attname="Frames 256 to 511 octets",             length=4, setbycreate=false },
	  { attname="Frames 512 to 1 023 octets",           length=4, setbycreate=false },
	  { attname="Frames 1024 to 1518 octets",           length=4, setbycreate=false }},

[340] = { me_class_name = "BBF TR-069 management server",
	  { attname="Administrative state", length=1, setbycreate=false },
	  { attname="ACS network address",  length=2, setbycreate=false },
	  { attname="Associated tag",       length=2, setbycreate=false }},

[341] = { me_class_name = "GEM port network CTP performance monitoring history data",
	{ attname="Interval end time", length=1, setbycreate=true }, -- 1
	{ attname="Threshold data 1/2 ID", length=2, setbycreate=true }, -- 2
	{ attname="Transmitted GEM frames", length=4, setbycreate=false }, -- 3
	{ attname="Received GEM frames", length=4, setbycreate=false }, -- 4
	{ attname="Received payload bytes", length=8, setbycreate=false }, -- 5
	{ attname="Transmitted payload bytes", length=8, setbycreate=false }, -- 6
	{ attname="Encryption key errors", length=4, setbycreate=false }}, -- 7

[345] = { me_class_name = "XG-PON downstream management performance monitoring history data",
	  { attname="Interval end time",                               length=1, setbycreate=false },
	  { attname="Threshold data 1/2 ID",                           length=2, setbycreate=true  },
	  { attname="PLOAM message integrity check (MIC) error count", length=4, setbycreate=false },
	  { attname="Downstream PLOAM messages count",                 length=4, setbycreate=false },
	  { attname="Profile messages received",                       length=4, setbycreate=false },
	  { attname="Ranging_time messages received",                  length=4, setbycreate=false },
	  { attname="Deactivate_ONU-ID messages received",             length=4, setbycreate=false },
	  { attname="Disable_serial_number messages received",         length=4, setbycreate=false },
	  { attname="Request_registration messages received",          length=4, setbycreate=false },
	  { attname="Assign_alloc-ID messages received",               length=4, setbycreate=false },
	  { attname="Key_control messages received",                   length=4, setbycreate=false },
	  { attname="Sleep_allow messages received",                   length=4, setbycreate=false },
	  { attname="Baseline OMCI messages received count",           length=4, setbycreate=false },
	  { attname="Extended OMCI messages received count",           length=4, setbycreate=false },
	  { attname="Assign_ONU-ID messages received",                 length=4, setbycreate=false },
	  { attname="OMCI MIC error count",                            length=4, setbycreate=false }},

[347] = { me_class_name = "IPv6 host config data",
	{ attname="IP options", length=1, setbycreate=true },
	{ attname="MAC address", length=6, setbycreate=true },
	{ attname="Onu identifier", length=25, setbycreate=true },
	{ attname="IPv6 link local address", length=16, setbycreate=true },
	{ attname="IPv6 address", length=16, setbycreate=true },
	{ attname="Default router", length=16, setbycreate=true },
	{ attname="Primary DNS", length=16, setbycreate=true },
	{ attname="Secondary DNS", length=16, setbycreate=true },
	{ attname="Current address table", length=24, setbycreate=true },
	{ attname="Current default router table", length=16, setbycreate=true },
	{ attname="Current DNS table", length=16, setbycreate=true },
	{ attname="Dynamic host configuration protocol unique identifier (DUID)", length=25, setbycreate=true },
	{ attname="On-link prefix", length=26, setbycreate=false },
	{ attname="Current on-link prefix table", length=26, setbycreate=false },
	{ attname="Relay agent options", length=2, setbycreate=false }},

[453] = { me_class_name = "Enhanced FEC performance monitoring history data",
    { attname="Interval end time", length=1, setbycreate=true},
    { attname="Threshold data 64 bit ID", length=2, setbycreate=true},
    { attname="Corrected bytes", length=8, setbycreate=true},
    { attname="Corrected code words", length=8, setbycreate=true},
    { attname="Uncorrectable code words", length=8, setbycreate=true},
    { attname="Total code words", length=8, setbycreate=true},
    { attname="FEC errored seconds", length=2, setbycreate=true}},
}

setmetatable(omci_def, mt2)

-- GUI field definition
local f = omciproto.fields
f.tci            = ProtoField.uint16( "omciproto.tci",             "Transaction Correlation ID")
f.msg_type_db    = ProtoField.uint8(  "omciproto.msg_type_db",     "Destination Bit",         base.HEX, nil,     0x80)
f.msg_type_ar    = ProtoField.uint8(  "omciproto.msg_type_ar",     "Acknowledge Request",     base.HEX, nil,     0x40)
f.msg_type_ak    = ProtoField.uint8(  "omciproto.msg_type_ak",     "Acknowledgement",         base.HEX, nil,     0x20)
f.msg_type_mt    = ProtoField.uint8(  "omciproto.msg_type_mt",     "Message Type",            base.DEC, msgtype, 0x1F)
f.dev_id         = ProtoField.uint8(  "omciproto.dev_id",          "Device Identifier",       base.HEX)
f.me_id          = ProtoField.uint16( "omciproto.me_id",           "Managed Entity Instance", base.HEX)
f.me_class       = ProtoField.uint16( "omciproto.me_class",        "Managed Entity Class",    base.DEC)
f.me_class_str   = ProtoField.string( "omciproto.me_class_str",    "Managed Entity Class")
f.attribute_mask = ProtoField.uint16( "omciproto.attribtute_mask", "Attribute Mask",          base.HEX, nil,     0xFFFF)
f.attribute      = ProtoField.bytes(  "omciproto.attribute",       "Attribute")
f.content        = ProtoField.bytes(  "omciproto.content",         "Message Content")
f.trailer        = ProtoField.bytes(  "omciproto.trailer",         "Trailer")
f.cpcsuu_cpi     = ProtoField.uint16( "omciproto.cpcsuu_cpi",      "CPCS-UU and CPI",         base.HEX)
f.cpcssdu_length = ProtoField.uint16( "omciproto.cpcssdu_length",  "CPCS-SDU Length",         base.HEX)
f.crc32          = ProtoField.uint32( "omciproto.crc32",           "CRC32",                   base.HEX)

-- The dissector function
local function Userdata2String(userdata)
local attr_bytes_string = ""
	for i = 0, userdata:len() - 1 do
		attr_bytes_string = attr_bytes_string .. string.format("%c",userdata(i,1):uint())
	end
	return attr_bytes_string
end

-- Function to convert bytes to hex string
local function bytes_to_hex(bytes)
    local hex_string = ''
    for i = 0, bytes:len() - 1 do
        hex_string = hex_string .. string.format('%02X', bytes:range(i, 1):uint())
    end
    return hex_string
end

-- Function to convert an integer to a hex string
local function int_to_hex(int_value, bit_length)
    local hex_length = math.ceil(bit_length / 4)
    return string.format("%0" .. hex_length .. "X", int_value)
end

-- Define a trim function to remove leading and trailing whitespace from strings
local function trim(s)
    return s:match("^%s*(.-)%s*$")
end

-- Function to get Downstream Mode description from ME 171
local function get_downstream_mode_description(value)
    local descriptions = {
        [0] = "inverse of the upstream",
        [1] = "unmodified",
        [2] = "Filter on VID and P-bit value. On a match, perform the inverse operation on both the VID and P-bit value. If no match is found, forward the frame unmodified",
        [3] = "Filter on VID only. On a match, perform the inverse VID operation only; pass the P bits through. If no match is found, forward the frame unmodified",
        [4] = "Filter on P-bit only. On a match, perform the inverse P-bit operation only; pass the VID through. If no match is found, forward the frame unmodified",
        [5] = "Filter on VID and P-bit value. On a match, perform the inverse operation on both the VID and P-bit value. If no match is found, discard the frame",
        [6] = "Filter on VID. On a match, perform the inverse operation on the VID only; pass the P bits through. If no match is found, discard the frame.",
        [7] = "Filter on P-bit only. On a match, perform the inverse P-bit operation only; pass the VID through. If no match is found, discard the frame",
        [8] = "discard all downstream traffic"
    }
    return descriptions[value] or "Unknown"
end

-- Function to get Forward Operation description
local function get_forward_operation_description(value)
    local descriptions = {
        [0x00] = "Tagged: Bridging (a) (no investigation) | Untagged: Bridging (a)",
        [0x01] = "Tagged: Discarding (c) | Untagged: Bridging (a)",
        [0x02] = "Tagged: Bridging (a) (no investigation) | Untagged: Discarding (c)",
        [0x03] = "Tagged: Action (h) (VID investigation) | Untagged: Bridging (a)",
        [0x04] = "Tagged: Action (h) (VID investigation) | Untagged: Discarding (c)",
        [0x05] = "Tagged: Action (g) (VID investigation) | Untagged: Bridging (a)",
        [0x06] = "Tagged: Action (g) (VID investigation) | Untagged: Discarding (c)",
        [0x07] = "Tagged: Action (h) (user priority investigation) | Untagged: Bridging (a)",
        [0x08] = "Tagged: Action (h) (user priority investigation) | Untagged: Discarding (c)",
        [0x09] = "Tagged: Action (g) (user priority investigation) | Untagged: Bridging (a)",
        [0x0A] = "Tagged: Action (g) (user priority investigation) | Untagged: Discarding (c)",
        [0x0B] = "Tagged: Action (h) (TCI investigation) | Untagged: Bridging (a)",
        [0x0C] = "Tagged: Action (h) (TCI investigation) | Untagged: Discarding (c)",
        [0x0D] = "Tagged: Action (g) (TCI investigation) | Untagged: Bridging (a)",
        [0x0E] = "Tagged: Action (g) (TCI investigation) | Untagged: Discarding (c)",
        [0x0F] = "Tagged: Action (h) (VID investigation) | Untagged: Bridging (a)",
        [0x10] = "Tagged: Action (h) (VID investigation) | Untagged: Discarding (c)",
        [0x11] = "Tagged: Action (h) (user priority investigation) | Untagged: Bridging (a)",
        [0x12] = "Tagged: Action (h) (user priority investigation) | Untagged: Discarding (c)",
        [0x13] = "Tagged: Action (h) (TCI investigation) | Untagged: Bridging (a)",
        [0x14] = "Tagged: Action (h) (TCI investigation) | Untagged: Discarding (c)",
        [0x15] = "Tagged: Bridging (a) (no investigation) | Untagged: Discarding (c)",
        [0x16] = "Tagged: Action (j) (VID investigation) | Untagged: Bridging (a)",
        [0x17] = "Tagged: Action (j) (VID investigation) | Untagged: Discarding (c)",
        [0x18] = "Tagged: Action (j) (user priority investigation) | Untagged: Bridging (a)",
        [0x19] = "Tagged: Action (j) (user priority investigation) | Untagged: Discarding (c)",
        [0x1A] = "Tagged: Action (j) (TCI investigation) | Untagged: Bridging (a)",
        [0x1B] = "Tagged: Action (j) (TCI investigation) | Untagged: Discarding (c)",
        [0x1C] = "Tagged: Action (h) (VID investigation) | Untagged: Bridging (a)",
        [0x1D] = "Tagged: Action (h) (VID investigation) | Untagged: Discarding (c)",
        [0x1E] = "Tagged: Action (h) (user priority investigation) | Untagged: Bridging (a)",
        [0x1F] = "Tagged: Action (h) (user priority investigation) | Untagged: Discarding (c)",
        [0x20] = "Tagged: Action (h) (TCI investigation) | Untagged: Bridging (a)",
        [0x21] = "Tagged: Action (h) (TCI investigation) | Untagged: Discarding (c)"
    }
    return descriptions[value] or "Unknown"
end

-- Function to parse VLAN IDs from the VLAN Filter List from ME 84
local function parse_vlan_filter_list(attr_bytes)
    local vlan_ids = {}
    local num_entries = math.floor(attr_bytes:len() / 2)
    for i = 0, num_entries - 1 do
        local vlan_id = attr_bytes:range(i * 2, 2):uint()
        table.insert(vlan_ids, vlan_id)
    end
    return vlan_ids
end

-- Define the OMCC version table from ME 257 ONU2-G
local omcc_versions = {
    [0x81] = "ITU-T G.984.4 2004 Amd.1 (06/05)",
    [0x82] = "ITU-T G.984.4 2004 Amd.2 (03/06)",
    [0x83] = "ITU-T G.984.4 2004 Amd.3 (12/06)",
    [0x84] = "ITU-T G.984.4 2008 (02/08)",
    [0x85] = "ITU-T G.984.4 2008 Amd.1 (06/09)",
    [0x86] = "ITU-T G.984.4 2008 Amd.2 (2009). Baseline message set only, without the extended message set option",
    [0x96] = "ITU-T G.984.4 2008 Amd.2 (2009). Extended message set option, in addition to the baseline message set.",
    [0xA0] = "ITU-T G.988 (2010). Baseline message set only, without the extended message set option",
    [0xA1] = "ITU-T G.988 Amd.1 (2011). Baseline message set only",
    [0xA2] = "ITU-T G.988 Amd.2 (2012). Baseline message set only",
    [0xA3] = "ITU-T G.988 (2012). Baseline message set only",
    [0xA4] = "ITU-T G.988 Amd. 1 (2014). Baseline message set only",
    [0xB0] = "ITU-T G.988 (2010). Baseline and extended message set",
    [0xB1] = "ITU-T G.988 Amd.1 (2011). Baseline and extended message set",
    [0xB2] = "ITU-T G.988 Amd.2 (2012). Baseline and extended message set",
    [0xB3] = "ITU-T G.988 (2012). Baseline and extended message set",
    [0xB4] = "ITU-T G.988 Amd1 (2014) Baseline and extended message set",
    [0xB5] = "Do not use"
}

-- Define the translation tables for Security Capability for ME 257 ONU2-G
local security_capabilities = {
    [0] = "Reserved",
    [1] = "Advanced encryption standard-128 (AES-128) payload encryption supported",
    [2] = "Reserved",
    [3] = "AES-128 and AES-256 payload encryption supported",
    [7] = "AES-128, AES-256, and Camellia-128 payload encryption supported",
    [11] = "AES-128, AES-256, and Camellia-256 payload encryption supported",
    [15] = "AES-128, AES-256, Camellia-128, and Camellia-256 payload encryption supported",
    [19] = "AES-128, AES-256, and SM4(-128) payload encryption supported",
    [23] = "AES-128, AES-256, SM4(-128), and Camellia-128 payload encryption supported",
    [27] = "AES-128, AES-256, SM4(-128), and Camellia-256 payload encryption supported",
    [31] = "AES-128, AES-256, SM4(-128), Camellia-128, and Camellia-256 payload encryption supported"
}

-- Define the translation tables for Security Mode for ME 257 ONU2-G
local security_modes = {
    [0] = "Reserved",
    [1] = "AES-128 algorithm",
    [2] = "AES-256 algorithm",
    [3] = "Camellia-128 algorithm",
    [4] = "Camellia-256 algorithm",
    [5] = "SM4(-128) algorithm"
}

-- Define the translation tables for Connectivity Capability for ME 257 ONU2-G
local connectivity_capability = {
    [1] = "N:1 bridging",
    [2] = "1:M mapping",
    [3] = "1:P filtering",
    [4] = "N:M bridge-mapping",
    [5] = "1:MP map-filtering",
    [6] = "N:P bridge-filtering",
    [7] = "N:MP bridge-map-filtering"
}

-- Define the translation tables for Current Connectivity mode for ME 257 ONU2-G
local current_connectivity_modes = {
    [0] = "No selection (default)",
    [1] = "N:1 bridging",
    [2] = "1:M mapping",
    [3] = "1:P filtering",
    [4] = "N:M bridge-mapping",
    [5] = "1:MP map-filtering",
    [6] = "N:P bridge-filtering",
    [7] = "N:MP bridge-map-filtering"
}

-- Define the translation tables for Quality of Service Configuration Flexibility for ME 257 ONU2-G
--[[ local qos_configuration_flexibility = {
    [1] = "Priority queue ME: Port field of related port attribute is RW and can point to any T-CONT or UNI port in the same slot",
    [2] = "Priority queue ME: The traffic scheduler pointer is permitted to refer to any other traffic scheduler in the same slot",
    [3] = "Traffic scheduler ME: T-CONT pointer is RW",
    [4] = "Traffic scheduler ME: Policy attribute is RW",
    [5] = "T-CONT ME: Policy attribute is RW",
    [6] = "Priority queue ME: Priority field of related port attribute is RW"
} ]]

local qos_configuration_flexibility = {
    [1] = "1",
    [2] = "2",
    [3] = "3",
    [4] = "4",
    [5] = "5",
    [6] = "6"
}

-- Table for Actual Plug-in Unit Type with intervals handled in a custom function for ME 5 (Cardholder)
local actual_plugin_unit_type_table = {
    [0] = "No LIM (Default value)",
    [1] = "Various ATM based UNIs (See ITU-T G.983.2)",
    [2] = "Various ATM based UNIs (See ITU-T G.983.2)",
    [3] = "Various ATM based UNIs (See ITU-T G.983.2)",
    [4] = "Various ATM based UNIs (See ITU-T G.983.2)",
    [5] = "Various ATM based UNIs (See ITU-T G.983.2)",
    [6] = "Various ATM based UNIs (See ITU-T G.983.2)",
    [7] = "Various ATM based UNIs (See ITU-T G.983.2)",
    [8] = "Various ATM based UNIs (See ITU-T G.983.2)",
    [9] = "Various ATM based UNIs (See ITU-T G.983.2)",
    [10] = "Various ATM based UNIs (See ITU-T G.983.2)",
    [11] = "Various ATM based UNIs (See ITU-T G.983.2)",
    [12] = "Various ATM based UNIs (See ITU-T G.983.2)",
    [13] = "C1.5 (DS1) 1.544 Mbit/s local (T-interface) module",
    [14] = "C2.0 (E1) 2.048 Mbit/s local (T-interface) module",
    [15] = "C6.3 (J2) 6.312 Mbit/s local (T-interface) module",
    [16] = "C-DS1/E1 Configurable DS1/E1 module",
    [17] = "C-DS1/E1/J1 Configurable DS1/E1/J1 module",
    [22] = "10BASE-T IEEE 802.3 10BASE-T Ethernet LAN IF",
    [23] = "100BASE-T IEEE 802.3 100BASE-T Ethernet LAN IF",
    [24] = "10/100 BASE-T IEEE 802.3 10/100 BASE-T Ethernet LAN IF",
    [28] = "C1.5 (J1) 1.544 Mbit/s local (T-interface) module",
    [32] = "POTS",
    [33] = "ISDN-BRI ISDN basic rate interface (deprecated)",
    [34] = "Gigabit optical Ethernet",
    [35] = "xDSL IF",
    [36] = "SHDSL IF",
    [37] = "VDSL IF [ITU-T G.993.1]",
    [38] = "Video service Video module",
    [39] = "LCT Local craft terminal interface",
    [40] = "Wireless interface [IEEE 802.11]",
    [41] = "xDSL/POTS Combination xDSL and POTS interfaces",
    [42] = "VDSL/POTS Combination VDSL [ITU-T G.993.1] and POTS interfaces",
    [43] = "Common equipment Circuit packs such as removable power supply modules or ONU controllers",
    [44] = "Combined video UNI and PON interface",
    [45] = "Mixed services equipment",
    [46] = "MoCA",
    [47] = "IEEE 802.3 10/100/1000 BASE-T LAN Ethernet LAN interface",
    [48] = "VEIP",
    [49] = "IEEE 802.3 10G BASE-T Ethernet LAN interface",
    [50] = "IEEE 802.3 2.5GBASE-T Ethernet LAN interface",
    [51] = "IEEE 802.3 5GBASE-T Ethernet LAN interface",
    [52] = "IEEE 802.3 25GBASE-T Ethernet LAN interface",
    [53] = "IEEE 802.3 40GBASE-T Ethernet LAN interface",
    [54] = "IEEE 802.3 1000BASE-LX Ethernet optical interface",
    [55] = "IEEE 802.3 1000BASE-SX Ethernet optical interface",
    [56] = "IEEE 802.3 10GBASE-SR optical interface",
    [57] = "IEEE 802.3 10GBASE-LX4 optical interface",
    [58] = "IEEE 802.3 10GBASE-LRM optical interface",
    [59] = "IEEE 802.3 10GBASE-LR optical interface",
    [60] = "IEEE 802.3 10GBASE-ER optical interface",
    [61] = "IEEE 802.3 10GBASE-SW optical interface",
    [62] = "IEEE 802.3 10GBASE-LW optical interface",
    [63] = "IEEE 802.3 10GBASE-EW optical interface",
    [64] = "IEEE 802.3 25GBASE-SR optical interface",
    [65] = "IEEE 802.3 40GBASE-SR optical interface",
    [66] = "IEEE 802.3 40GBASE-LR optical interface",
    [67] = "IEEE 802.3 40GBASE-ER4 optical interface",
    [68] = "Any IEEE 802.3 10GBASE-T with XGMII and GMII interface",
    [69] = "Any IEEE 802.3 10G optical interface",
    [70] = "Any IEEE 802.3 40G optical interface",
    [71] = "ITU-T G.9701 G.fast",
    [227] = "HSP interface with 49.7664 Gbit/s downstream, 49.7664 Gbit/s upstream",
    [228] = "HSP interface with 49.7664 Gbit/s downstream, 24.8832 Gbit/s upstream",
    [229] = "HSP interface with 49.7664 Gbit/s downstream, 12.4416 Gbit/s upstream",
    [230] = "Multi-PON Any ITU-T PON type",
    [231] = "PtP WDM PON line rate class 1",
    [232] = "PtP WDM PON line rate class 2",
    [233] = "PtP WDM PON line rate class 3",
    [234] = "ITU-T G.989 TWDM-PON interface, 9.95328 G downstream/2.48832 upstream",
    [235] = "ITU-T G.989 TWDM-PON interface, 9.95328 G downstream/9.95328 upstream",
    [236] = "ITU-T G.989 TWDM-PON interface, 2.48832 G downstream/2.48832 G upstream",
    [237] = "XG-PON interface, 10G downstream and 2.488G upstream",
    [238] = "XG-PON interface, 10G downstream and 10G upstream",
    [239] = "Mid-span PON reach extender UNI",
    [240] = "Mid-span PON reach extender ANI",
    [241] = "Mid-span PON reach extender upstream optical amplifier",
    [242] = "Mid-span PON 2488/1244 reach extender downstream optical amplifier",
    [248] = "GPON interface, 2 488 Mbit/s downstream and 1 244 Mbit/s upstream",
    [255] = "Plug-and-play/Unknown"
}

-- Function to get description for actual plug-in unit type for ME 5 (Cardholder)
local function get_actual_plugin_unit_type_desc(value)
    if actual_plugin_unit_type_table[value] then
        return actual_plugin_unit_type_table[value]
    elseif value >= 25 and value <= 27 then
        return "Various non-Ethernet LAN technologies (See ITU-T G.983.2)"
    elseif value >= 29 and value <= 31 then
        return "Various ATM interfaces (See ITU-T G.984.4)"
    elseif value >= 72 and value <= 191 then
        return "Reserved"
    elseif value >= 192 and value <= 223 then
        return "Vendor-specific"
    elseif value >= 224 and value <= 226 then
        return "Reserved"
    elseif value >= 249 and value <= 254 then
        return "G-PON and B-PON interfaces of diverse rates"
    else
        return "Unknown"
    end
end

-- Table for Invoke Protection Switch for ME 5 (Cardholder)
local invoke_protection_switch_table = {
    [0] = "Release protection switch",
    [1] = "Operate protection switch, protect cardholder unspecified",
    [2] = "Operate protection switch, use first protect cardholder",
    [3] = "Operate protection switch, use second protect cardholder"
}

-- Table for Alarm-reporting Control (ARC) for ME 5 (Cardholder)
local arc_table = {
    [0] = "No autonomous alarm-reporting",
    [1] = "Autonomous alarm-reporting"
}


-- Table for Administrative State for ME 6 (Circuit Pack) and for ME 264 UNI-G
local administrative_state_table = {
    [0] = "Unlocked",
    [1] = "Locked"
}

-- Table for Operational State for ME 6 (Circuit Pack)
local operational_state_table = {
    [0] = "Enabled",
    [1] = "Disabled",
    [2] = "Unknown"
}

-- Table for Bridged or IP indication for ME 6 (Circuit Pack)
local bridged_or_ip_ind_table = {
    [0] = "Bridged",
    [1] = "IP router",
    [2] = "Both bridged and IP router functions"
}

-- Table for Card Configuration for ME 6 (Circuit Pack)
local card_configuration_table = {
    [0] = "DS1",
    [1] = "E1",
    [2] = "J1"
}


-- Table for Management Capability for ME 264 UNI-G
local management_capability_table = {
    [0] = "OMCI only",
    [1] = "Non-OMCI only",
    [2] = "Both OMCI and non-OMCI"
}


-- Helper functions to dissect dinamic table control from ME 309 (Multicast Operations Profile)
local bit32 = require("bit32")  -- Ensure bitwise operations are available

local function dissectRowPart0(row, row_subtree)
    local gem_port_id = row(2, 2):uint()
    local vlan_id = row(4, 2):uint()
    
    -- Extract Source IP as X.X.X.X
    local source_ip = string.format("%d.%d.%d.%d", row(6,1):uint(), row(7,1):uint(), row(8,1):uint(), row(9,1):uint())

    -- Extract Destination IP Start (first IP of range)
    local dest_ip_start = string.format("%d.%d.%d.%d", row(10,1):uint(), row(11,1):uint(), row(12,1):uint(), row(13,1):uint())

    -- Calculate Destination IP End (last IP in range)
    local dest_ip_end = string.format("%d.%d.%d.%d",
        bit32.bor(row(14,1):uint()),  -- Adjust first byte for multicast range
        bit32.bor(row(15,1):uint()),
        bit32.bor(row(16,1):uint()),
        bit32.bor(row(17,1):uint())
    )

    -- Add values to Wireshark display
    row_subtree:add(row(2, 2), string.format("  GEM Port ID: %d", gem_port_id))
    row_subtree:add(row(4, 2), string.format("  VLAN ID: %d", vlan_id))
    row_subtree:add(row(6, 4), string.format("  Source IP: %s", source_ip))
    row_subtree:add(row(10, 8), string.format("  Destination IP Range: %s - %s", dest_ip_start, dest_ip_end))
end

local function dissectRowPart1(row, row_subtree)
    local imputed_bandwidth = row(2, 4):uint()
    local preview_control = row(6, 1):uint()

    row_subtree:add(row(2, 4), string.format("  Imputed Group Bandwidth: %d kbps", imputed_bandwidth))
    row_subtree:add(row(6, 1), string.format("  Preview Control: %d", preview_control))
end

local function dissectRowPart2(row, row_subtree)
    local extra_info = row(2, 8) -- Assuming some reserved fields or extra attributes

    row_subtree:add(row(2, 8), string.format("  Additional Info: %s", tostring(extra_info)))
end

---> ATTRIBUTS OF ME 5 | me_class:uint() == 5 me_class_name == "Cardholder"
local function dissect_cardholder(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Actual Plug-in Unit Type"
        local value = attr_bytes:uint()
        local desc = get_actual_plugin_unit_type_desc(value)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
	elseif attribute_id == 2 then
		local nameAttribute = "Expected plug-in unit type"
		local value = attr_bytes:uint()
		local desc = get_actual_plugin_unit_type_desc(value)
		content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 3 then
        local nameAttribute = "Expected Port Count"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, value))
    elseif attribute_id == 4 then
        local nameAttribute = "Expected Equipment ID"
        local value = attr_bytes:stringz()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, value))
    elseif attribute_id == 5 then
        local nameAttribute = "Actual Equipment ID"
        local value = attr_bytes:stringz()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, value))
    elseif attribute_id == 6 then
        local nameAttribute = "Protection Profile Pointer"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, value))
    elseif attribute_id == 7 then
        local nameAttribute = "Invoke Protection Switch"
        local value = attr_bytes:uint()
        local desc = invoke_protection_switch_table[value] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 8 then
        local nameAttribute = "Alarm-reporting Control (ARC)"
        local value = attr_bytes:uint()
        local desc = arc_table[value] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 9 then
        local nameAttribute = "ARC Interval"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, value))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

---> ATTRIBUTS OF ME 6 | me_class:uint() == 6 me_class_name == "Circuit Pack"
local function dissect_circuit_pack(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Type"
        local value = attr_bytes:uint()
        local desc = get_actual_plugin_unit_type_desc(value)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 2 then
        local nameAttribute = "Number of ports"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, value))
    elseif attribute_id == 3 then
        local nameAttribute = "Serial number"
        local vendor_id = attr_bytes:range(0, 4):string()
        local serial_number_hex = attr_bytes:range(4, 4):bytes()
        local serial_number_str = string.format("%s%s", vendor_id, tostring(serial_number_hex))
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, serial_number_str))
    elseif attribute_id == 4 then
        local nameAttribute = "Version"
        local value = attr_bytes:stringz()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, value))
    elseif attribute_id == 5 then
        local nameAttribute = "Vendor ID"
        local value = attr_bytes:stringz()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, value))
    elseif attribute_id == 6 then
        local nameAttribute = "Administrative state"
        local value = attr_bytes:uint()
        local desc = administrative_state_table[value] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 7 then
        local nameAttribute = "Operational state"
        local value = attr_bytes:uint()
        local desc = operational_state_table[value] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 8 then
        local nameAttribute = "Bridged or IP indication"
        local value = attr_bytes:uint()
        local desc = bridged_or_ip_ind_table[value] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 9 then
        local nameAttribute = "Equipment ID"
        local value = attr_bytes:stringz()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, value))
    elseif attribute_id == 10 then
        local nameAttribute = "Card configuration"
        local value = attr_bytes:uint()
        local desc = card_configuration_table[value] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 11 then
        local nameAttribute = "Total T-CONT buffer number"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, value))
    elseif attribute_id == 12 then
        local nameAttribute = "Total priority queue number"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, value))
    elseif attribute_id == 13 then
        local nameAttribute = "Total traffic scheduler number"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, value))
    elseif attribute_id == 14 then
        local nameAttribute = "Power shed override"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, value))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

---> ATTRIBUTS OF ME 7 | me_class:uint() == 7 me_class_name == "Software Image"
local function dissect_software_image(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Version"
        local version = attr_bytes:string()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, version))
    elseif attribute_id == 2 then
        local nameAttribute = "Is committed"
        local value = attr_bytes:uint()
        local description = value == 1 and "Committed" or "Uncommitted"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, value, description))
    elseif attribute_id == 3 then
        local nameAttribute = "Is active"
        local value = attr_bytes:uint()
        local description = value == 1 and "Active" or "Inactive"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, value, description))
    elseif attribute_id == 4 then
        local nameAttribute = "Is valid"
        local value = attr_bytes:uint()
        local description = value == 1 and "Valid" or "Invalid"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, value, description))
    elseif attribute_id == 5 then
        local nameAttribute = "Product code"
        local product_code = attr_bytes:string()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, product_code))
    elseif attribute_id == 6 then
        local nameAttribute = "Image hash"
        local image_hash = bytes_to_hex(attr_bytes)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, image_hash))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute (%s)", attribute_id, bytes_to_hex(attr_bytes)))
    end
end

-- Dissection function for PPTP Ethernet UNI (ME ID 11)
local function dissect_pptp_ethernet_uni(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Expected type"
        local expected_type = attr_bytes:uint()
        local desc = expected_type == 0 and "Autosense" or get_actual_plugin_unit_type_desc(expected_type)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, expected_type))
    elseif attribute_id == 2 then
        local nameAttribute = "Sensed type"
        local sensed_type = attr_bytes:uint()
        local desc = get_actual_plugin_unit_type_desc(sensed_type)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, sensed_type))
    elseif attribute_id == 3 then
        local nameAttribute = "Auto detection configuration"
        local auto_detection_config = attr_bytes:uint()
        local auto_detection_desc = {
            [0x00] = "Auto / Auto",
            [0x01] = "10 Mbit/s only / Full duplex only",
            [0x02] = "100 Mbit/s only / Full duplex only",
            [0x03] = "1000 Mbit/s only / Full duplex only",
            [0x04] = "Auto / Full duplex only",
            [0x05] = "10Gb/s only / Full duplex only",
            [0x06] = "2.5Gb/s only / Full duplex only",
            [0x07] = "5Gb/s only / Full duplex only",
            [0x08] = "25Gb/s only / Full duplex only",
            [0x09] = "40Gb/s only / Full duplex only",
            [0x10] = "10 Mbit/s only / Auto",
            [0x11] = "10 Mbit/s only / Half duplex only",
            [0x12] = "100 Mbit/s only / Half duplex only",
            [0x13] = "1000 Mbit/s only / Half duplex only",
            [0x14] = "Auto / Half duplex only",
            [0x20] = "1000 Mbit/s only / Auto",
            [0x30] = "100 Mbit/s only / Auto"
        }
        local desc = auto_detection_desc[auto_detection_config] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (0x%02X)", attribute_id, nameAttribute, desc, auto_detection_config))
    elseif attribute_id == 4 then
        local nameAttribute = "Ethernet loopback configuration"
        local loopback_config = attr_bytes:uint()
        local loopback_desc = {
            [0] = "No loopback",
            [3] = "Loop 3, loopback of downstream traffic after PHY transceiver"
        }
        local desc = loopback_desc[loopback_config] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, loopback_config))
    elseif attribute_id == 5 then
        local nameAttribute = "Administrative state"
        local admin_state = attr_bytes:uint()
        local desc = admin_state == 1 and "Locked" or "Unlocked"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, admin_state))
    elseif attribute_id == 6 then
        local nameAttribute = "Operational state"
        local operational_state = attr_bytes:uint()
        local desc = operational_state == 1 and "Disabled" or "Enabled"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, operational_state))
    elseif attribute_id == 7 then
        local nameAttribute = "Configuration ind"
        local config_ind = attr_bytes:uint()
        local config_desc = {
            [0x01] = "10BASE-T full duplex",
            [0x02] = "100BASE-T full duplex",
            [0x03] = "Gigabit Ethernet full duplex",
            [0x04] = "10Gb/s Ethernet full duplex",
            [0x05] = "2.5Gb/s Ethernet full duplex",
            [0x06] = "5Gb/s Ethernet full duplex",
            [0x07] = "25Gb/s Ethernet full duplex",
            [0x08] = "40Gb/s Ethernet full duplex",
            [0x11] = "10BASE-T half duplex",
            [0x12] = "100BASE-T half duplex",
            [0x13] = "Gigabit Ethernet half duplex"
        }
        local desc = config_desc[config_ind] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (0x%02X)", attribute_id, nameAttribute, desc, config_ind))
    elseif attribute_id == 8 then
        local nameAttribute = "Max frame size"
        local max_frame_size = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, max_frame_size))
    elseif attribute_id == 9 then
        local nameAttribute = "DTE or DCE ind"
        local dte_dce_ind = attr_bytes:uint()
        local dte_dce_desc = {
            [0] = "DCE or MDI-X (default)",
            [1] = "DTE or MDI",
            [2] = "Automatic selection"
        }
        local desc = dte_dce_desc[dte_dce_ind] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, dte_dce_ind))
    elseif attribute_id == 10 then
        local nameAttribute = "Pause time"
        local pause_time = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, pause_time))
    elseif attribute_id == 11 then
        local nameAttribute = "Bridged or IP ind"
        local bridged_ip_ind = attr_bytes:uint()
        local bridged_ip_desc = {
            [0] = "Bridged",
            [1] = "IP router",
            [2] = "Depends on the parent circuit pack"
        }
        local desc = bridged_ip_desc[bridged_ip_ind] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, bridged_ip_ind))
    elseif attribute_id == 12 then
        local nameAttribute = "ARC"
        local arc_value = attr_bytes:uint()
        local arc_desc = {
            [0] = "No autonomous alarm-reporting",
            [1] = "Autonomous alarm-reporting"
        }
        local desc = arc_desc[arc_value] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, arc_value))
    elseif attribute_id == 13 then
        local nameAttribute = "ARC interval"
        local arc_interval = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, arc_interval))
    elseif attribute_id == 14 then
        local nameAttribute = "PPPoE filter"
        local pppoe_filter = attr_bytes:uint()
        local desc = pppoe_filter == 1 and "Allow only PPPoE packets" or "Allow packets of all types"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, pppoe_filter))
    elseif attribute_id == 15 then
        local nameAttribute = "Power control"
        local power_control = attr_bytes:uint()
        local desc = power_control == 1 and "Power over Ethernet enabled" or "Power over Ethernet disabled"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, power_control))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for MAC Bridge Service Profile (ME ID 45)
local function dissect_mac_bridge_service_profile(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Spanning tree ind"
        local spanning_tree_ind = attr_bytes:uint()
        local desc = spanning_tree_ind == 1 and "Enabled" or "Disabled"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, spanning_tree_ind))
    elseif attribute_id == 2 then
        local nameAttribute = "Learning ind"
        local learning_ind = attr_bytes:uint()
        local desc = learning_ind == 1 and "Enabled" or "Disabled"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, learning_ind))
    elseif attribute_id == 3 then
        local nameAttribute = "Port bridging ind"
        local port_bridging_ind = attr_bytes:uint()
        local desc = port_bridging_ind == 1 and "Enabled" or "Disabled"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, port_bridging_ind))
    elseif attribute_id == 4 then
        local nameAttribute = "Priority"
        local priority = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, priority))
    elseif attribute_id == 5 then
        local nameAttribute = "Max age"
        local max_age = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%.2f seconds)", attribute_id, nameAttribute, max_age, max_age / 256.0))
    elseif attribute_id == 6 then
        local nameAttribute = "Hello time"
        local hello_time = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%.2f seconds)", attribute_id, nameAttribute, hello_time, hello_time / 256.0))
    elseif attribute_id == 7 then
        local nameAttribute = "Forward delay"
        local forward_delay = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%.2f seconds)", attribute_id, nameAttribute, forward_delay, forward_delay / 256.0))
    elseif attribute_id == 8 then
        local nameAttribute = "Unknown MAC address discard"
        local unknown_mac_discard = attr_bytes:uint()
        local desc = unknown_mac_discard == 1 and "Discard" or "Forward"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, unknown_mac_discard))
    elseif attribute_id == 9 then
        local nameAttribute = "MAC learning depth"
        local mac_learning_depth = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, mac_learning_depth))
    elseif attribute_id == 10 then
        local nameAttribute = "Dynamic filtering ageing time"
        local dynamic_filtering_ageing_time = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d seconds", attribute_id, nameAttribute, dynamic_filtering_ageing_time))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

---> ATTRIBUTS OF ME 53 | me_class:uint() == 53 me_class_name == "Physical path termination point POTS UNI"
local function dissect_pots_uni(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Administrative state"
        local value = attr_bytes:uint()
        local description = value == 0 and "Unlocked" or (value == 1 and "Locked" or "Shutdown")
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, value, description))
    elseif attribute_id == 2 then
        local nameAttribute = "Deprecated"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s (Not used)", attribute_id, nameAttribute))
    elseif attribute_id == 3 then
        local nameAttribute = "ARC"
        local value = attr_bytes:uint()
        local description = value == 0 and "ARC not active" or "ARC active"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, value, description))
    elseif attribute_id == 4 then
        local nameAttribute = "ARC interval"
        local arc_interval = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, arc_interval))
    elseif attribute_id == 5 then
        local nameAttribute = "Impedance"
        local impedance = attr_bytes:uint()
        local description = impedance == 0 and "600 Ohm" or
                            (impedance == 1 and "900 Ohm" or
                             (impedance == 2 and "C1=150 nF, R1=750 Ohm, R2=270 Ohm" or
                              (impedance == 3 and "C1=115 nF, R1=820 Ohm, R2=220 Ohm" or
                               "C1=230 nF, R1=1050 Ohm, R2=320 Ohm")))
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, impedance, description))
    elseif attribute_id == 6 then
        local nameAttribute = "Transmission path"
        local value = attr_bytes:uint()
        local description = value == 0 and "Full-time on-hook transmission" or "Part-time on-hook transmission"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, value, description))
    elseif attribute_id == 7 then
        local nameAttribute = "Rx gain"
        local rx_gain = attr_bytes:int()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%.1f dB)", attribute_id, nameAttribute, rx_gain, rx_gain / 10))
    elseif attribute_id == 8 then
        local nameAttribute = "Tx gain"
        local tx_gain = attr_bytes:int()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%.1f dB)", attribute_id, nameAttribute, tx_gain, tx_gain / 10))
    elseif attribute_id == 9 then
        local nameAttribute = "Operational state"
        local value = attr_bytes:uint()
        local description = value == 0 and "Enabled" or "Disabled"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, value, description))
    elseif attribute_id == 10 then
        local nameAttribute = "Hook state"
        local value = attr_bytes:uint()
        local description = value == 0 and "On hook" or "Off hook"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, value, description))
    elseif attribute_id == 11 then
        local nameAttribute = "POTS holdover time"
        local pots_holdover_time = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d seconds", attribute_id, nameAttribute, pots_holdover_time))
    elseif attribute_id == 12 then
        local nameAttribute = "Nominal feed voltage"
        local nominal_feed_voltage = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d V", attribute_id, nameAttribute, nominal_feed_voltage))
    elseif attribute_id == 13 then
        local nameAttribute = "Loss of softswitch"
        local value = attr_bytes:uint()
        local description = value == 0 and "Disabled" or "Enabled"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, value, description))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute (%s)", attribute_id, bytes_to_hex(attr_bytes)))
    end
end

-- Dissection function for MAC Bridge Port Configuration Data (ME ID 47)
local function dissect_mac_bridge_port_config_data(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Bridge ID pointer"
        local bridge_id_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, bridge_id_pointer))
    elseif attribute_id == 2 then
        local nameAttribute = "Port number"
        local port_number = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, port_number))
    elseif attribute_id == 3 then
        local nameAttribute = "TP type"
        local tp_type = attr_bytes:uint()
        local tp_type_desc = {
            [1] = "Physical path termination point Ethernet UNI",
            [2] = "Interworking virtual circuit connection (VCC) termination point",
            [3] = "IEEE 802.1p mapper service profile",
            [4] = "IP host config data or IPv6 host config data",
            [5] = "GEM interworking termination point",
            [6] = "Multicast GEM interworking termination point",
            [7] = "Physical path termination point xDSL UNI part 1",
            [8] = "Physical path termination point VDSL UNI",
            [9] = "Ethernet flow termination point",
            [10] = "Reserved",
            [11] = "Virtual Ethernet interface point",
            [12] = "Physical path termination point MoCA UNI",
            [13] = "Ethernet in the first mile (EFM) bonding group"
        }
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, tp_type_desc[tp_type] or "Unknown", tp_type))
    elseif attribute_id == 4 then
        local nameAttribute = "TP pointer"
        local tp_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, tp_pointer))
    elseif attribute_id == 5 then
        local nameAttribute = "Port priority"
        local port_priority = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, port_priority))
    elseif attribute_id == 6 then
        local nameAttribute = "Port path cost"
        local port_path_cost = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, port_path_cost))
    elseif attribute_id == 7 then
        local nameAttribute = "Port spanning tree indicator"
        local port_spanning_tree_ind = attr_bytes:uint()
        local port_spanning_tree_desc = {
            [0] = "Disabled",
            [1] = "Enabled"
        }
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, port_spanning_tree_desc[port_spanning_tree_ind] or "Unknown", port_spanning_tree_ind))
    elseif attribute_id == 8 then
        local nameAttribute = "Deprecated 1"
        local deprecated_1 = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, deprecated_1))
    elseif attribute_id == 9 then
        local nameAttribute = "Deprecated 2"
        local deprecated_2 = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, deprecated_2))
    elseif attribute_id == 10 then
        local nameAttribute = "Port MAC address"
        local port_mac_address = attr_bytes:ether()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, port_mac_address))
    elseif attribute_id == 11 then
        local nameAttribute = "Outbound TD pointer"
        local outbound_td_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, outbound_td_pointer))
    elseif attribute_id == 12 then
        local nameAttribute = "Inbound TD pointer"
        local inbound_td_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, inbound_td_pointer))
    elseif attribute_id == 13 then
        local nameAttribute = "MAC learning depth"
        local mac_learning_depth = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, mac_learning_depth))
    elseif attribute_id == 14 then
        local nameAttribute = "LASP ID pointer"
        local lasp_id_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, lasp_id_pointer))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Function to handle VLAN Tagging Filter Data ME 84
local function dissect_vlan_tagging_filter_data(This_content_subtree, This_attr_bytes, This_i)
    local i = This_i
    local attr_bytes = This_attr_bytes
    local content_subtree = This_content_subtree

    if i == 1 then
        local nameAttribute = "VLAN filter list"
        local vlan_ids = parse_vlan_filter_list(attr_bytes)
        local vlan_list_str = table.concat(vlan_ids, ", ")
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. nameAttribute .. " = (" .. vlan_list_str .. ")")
    elseif i == 2 then
        local nameAttribute = "Forward operation"
        local value = attr_bytes:uint()
        local description = get_forward_operation_description(value)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = 0x%02X (%s)", i, nameAttribute, value, description))
    elseif i == 3 then
        local nameAttribute = "Number of entries"
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. nameAttribute .. " = (" .. bytes_to_hex(attr_bytes) .. ")")
    else
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": Unknown attribute = (" .. bytes_to_hex(attr_bytes) .. ")")
    end
end

-- Dissection function for IEEE 802.1p Mapper Service Profile (ME Class 130)
local function dissect_ieee_802_1p_mapper_service_profile(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "TP pointer"
        local tp_pointer = attr_bytes:uint()
        if tp_pointer == 0xFFFF then
            content_subtree:add(attr_bytes, string.format("%2.2d: %s = Bridging mapping (0xFFFF)", attribute_id, nameAttribute))
        else
            content_subtree:add(attr_bytes, string.format("%2.2d: %s = %04x", attribute_id, nameAttribute, tp_pointer))
        end
    elseif attribute_id >= 2 and attribute_id <= 9 then
        local p_bit_priority = attribute_id - 2
        local nameAttribute = string.format("Interwork TP pointer for P-bit priority %d", p_bit_priority)
        local interwork_tp_pointer = attr_bytes:uint()
        if interwork_tp_pointer == 0xFFFF then
            content_subtree:add(attr_bytes, string.format("%2.2d: %s = Discard (0xFFFF)", attribute_id, nameAttribute))
        else
            content_subtree:add(attr_bytes, string.format("%2.2d: %s = %04x", attribute_id, nameAttribute, interwork_tp_pointer))
        end
    elseif attribute_id == 10 then
        local nameAttribute = "Unmarked frame option"
        local unmarked_frame_option = attr_bytes:uint()
        local unmarked_frame_option_str = "Unknown (" .. unmarked_frame_option .. ")"
        if unmarked_frame_option == 0 then
            unmarked_frame_option_str = "Derive implied PCP field from DSCP bits of received frame (0)"
        elseif unmarked_frame_option == 1 then
            unmarked_frame_option_str = "Set implied PCP field to a fixed value specified by the default P-bit assumption (1)"
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, unmarked_frame_option_str))
    elseif attribute_id == 11 then
        local nameAttribute = "DSCP to P-bit mapping"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, attr_bytes:bytes():tohex()))
    elseif attribute_id == 12 then
        local nameAttribute = "Default P-bit assumption"
        local default_p_bit_assumption = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %02x", attribute_id, nameAttribute, default_p_bit_assumption))
    elseif attribute_id == 13 then
        local nameAttribute = "TP type"
        local tp_type = attr_bytes:uint()
        local tp_type_str = "Unknown (" .. tp_type .. ")"
        if tp_type == 0 then tp_type_str = "Mapper used for bridging-mapping (0)"
        elseif tp_type == 1 then tp_type_str = "Mapper directly associated with a PPTP Ethernet UNI (1)"
        elseif tp_type == 2 then tp_type_str = "Mapper directly associated with an IP host config data or IPv6 host config data ME (2)"
        elseif tp_type == 3 then tp_type_str = "Mapper directly associated with an Ethernet flow termination point (3)"
        elseif tp_type == 4 then tp_type_str = "Mapper directly associated with a PPTP xDSL UNI (4)"
        elseif tp_type == 5 then tp_type_str = "Reserved (5)"
        elseif tp_type == 6 then tp_type_str = "Mapper directly associated with a PPTP MoCA UNI (6)"
        elseif tp_type == 7 then tp_type_str = "Mapper directly associated with a virtual Ethernet interface point (7)"
        elseif tp_type == 8 then tp_type_str = "Mapper directly associated with an IW VCC termination point (8)"
        elseif tp_type == 9 then tp_type_str = "Mapper directly associated with an EFM bonding group (9)"
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, tp_type_str))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end


-- Dissection function for OLT-G (ME ID 131)
local function dissect_olt_g(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "OLT vendor ID"
        local vendor_id = attr_bytes:range(0, 4):string()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, vendor_id))
    elseif attribute_id == 2 then
        local nameAttribute = "Equipment ID"
        local equipment_id = attr_bytes:range(0, 20):stringz()
        equipment_id = equipment_id:gsub("%z", "") -- Remove any null characters
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, equipment_id))
    elseif attribute_id == 3 then
        local nameAttribute = "Version"
        local version = attr_bytes:range(0, 14):stringz()
        version = version:gsub("%z", "") -- Remove any null characters
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, version))
    elseif attribute_id == 4 then
        local nameAttribute = "Time of day information"
        local superframe_seq_number = attr_bytes:range(0, 4):uint()
        local timestamp = attr_bytes:range(4, 10):bytes():tohex()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = Superframe Sequence Number: %d, Timestamp: %s", attribute_id, nameAttribute, superframe_seq_number, timestamp))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end



-- Dissection function for IP Host Config Data (ME ID 134)
local function dissect_ip_host_config_data(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "IP options"
        local ip_options = attr_bytes:uint()
        local ip_options_desc = {}
        if bit.band(ip_options, 0x01) ~= 0 then table.insert(ip_options_desc, "Enable DHCP") end
        if bit.band(ip_options, 0x02) ~= 0 then table.insert(ip_options_desc, "Respond to pings") end
        if bit.band(ip_options, 0x04) ~= 0 then table.insert(ip_options_desc, "Respond to traceroute messages") end
        if bit.band(ip_options, 0x08) ~= 0 then table.insert(ip_options_desc, "Enable IP stack") end
        local ip_options_str = table.concat(ip_options_desc, ", ")
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (0x%02X)", attribute_id, nameAttribute, ip_options_str, ip_options))
    elseif attribute_id == 2 then
        local nameAttribute = "MAC address"
        local mac_address = attr_bytes:ether()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, mac_address))
    elseif attribute_id == 3 then
        local nameAttribute = "Onu identifier"
        local onu_identifier = attr_bytes:stringz()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, onu_identifier))
    elseif attribute_id == 4 then
        local nameAttribute = "IP address"
        local ip_address = attr_bytes:ipv4()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, ip_address))
    elseif attribute_id == 5 then
        local nameAttribute = "Mask"
        local mask = attr_bytes:ipv4()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, mask))
    elseif attribute_id == 6 then
        local nameAttribute = "Gateway"
        local gateway = attr_bytes:ipv4()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, gateway))
    elseif attribute_id == 7 then
        local nameAttribute = "Primary DNS"
        local primary_dns = attr_bytes:ipv4()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, primary_dns))
    elseif attribute_id == 8 then
        local nameAttribute = "Secondary DNS"
        local secondary_dns = attr_bytes:ipv4()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, secondary_dns))
    elseif attribute_id == 9 then
        local nameAttribute = "Current address"
        local current_address = attr_bytes:ipv4()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, current_address))
    elseif attribute_id == 10 then
        local nameAttribute = "Current mask"
        local current_mask = attr_bytes:ipv4()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, current_mask))
    elseif attribute_id == 11 then
        local nameAttribute = "Current gateway"
        local current_gateway = attr_bytes:ipv4()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, current_gateway))
    elseif attribute_id == 12 then
        local nameAttribute = "Current primary DNS"
        local current_primary_dns = attr_bytes:ipv4()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, current_primary_dns))
    elseif attribute_id == 13 then
        local nameAttribute = "Current secondary DNS"
        local current_secondary_dns = attr_bytes:ipv4()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, current_secondary_dns))
    elseif attribute_id == 14 then
        local nameAttribute = "Domain name"
        local domain_name = attr_bytes:stringz()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, domain_name))
    elseif attribute_id == 15 then
        local nameAttribute = "Host name"
        local host_name = attr_bytes:stringz()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, host_name))
    elseif attribute_id == 16 then
        local nameAttribute = "Relay agent options"
        local relay_agent_options = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, relay_agent_options))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for IP Host Performance Monitoring History Data (ME ID 135)
local function dissect_ip_host_performance_monitoring_history_data(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Interval end time"
        local interval_end_time = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, interval_end_time))
    elseif attribute_id == 2 then
        local nameAttribute = "Threshold data 1/2 ID"
        local threshold_data_id = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, threshold_data_id))
    elseif attribute_id == 3 then
        local nameAttribute = "ICMP errors"
        local icmp_errors = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, icmp_errors))
    elseif attribute_id == 4 then
        local nameAttribute = "DNS errors"
        local dns_errors = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, dns_errors))
    elseif attribute_id == 5 then
        local nameAttribute = "DHCP timeouts"
        local dhcp_timeouts = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, dhcp_timeouts))
    elseif attribute_id == 6 then
        local nameAttribute = "IP address conflict"
        local ip_address_conflict = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, ip_address_conflict))
    elseif attribute_id == 7 then
        local nameAttribute = "Out of memory"
        local out_of_memory = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, out_of_memory))
    elseif attribute_id == 8 then
        local nameAttribute = "Internal error"
        local internal_error = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, internal_error))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end



---> ATTRIBUTS OF ME 138 | me_class:uint() == 138 me_class_name == "Voip Config Data"
local function dissect_voip_config_data(content_subtree, attr_bytes, attribute_id)
	local bit = bit32
    if attribute_id == 1 then
        local nameAttribute = "Available signalling protocols"
        local protocols = attr_bytes:uint()
        local protocol_table = {
            [1] = "SIP", [2] = "ITU-T H.248", [3] = "MGCP"
        }
        local description = ""
        for bit_num, name in pairs(protocol_table) do
            if bit.band(protocols, bit.lshift(1, bit_num - 1)) ~= 0 then
                description = description .. name .. " "
            end
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, trim(description)))
    elseif attribute_id == 2 then
        local nameAttribute = "Signalling protocol used"
        local protocol = attr_bytes:uint()
        local protocol_table = {
            [0] = "None", [1] = "SIP", [2] = "ITU-T H.248",
            [3] = "MGCP", [0xFF] = "Selected by non-OMCI management interface"
        }
        local description = protocol_table[protocol] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, protocol, description))
    elseif attribute_id == 3 then
        local nameAttribute = "Available VoIP configuration methods"
        local methods = attr_bytes:uint()
        local method_table = {
            [1] = "OMCI", [2] = "Configuration file retrieval", [3] = "BBF TR-069",
            [4] = "IETF sipping config framework", [5] = "BBF TR-369"
        }
        local description = ""
        for bit_num, name in pairs(method_table) do
            if bit.band(methods, bit.lshift(1, bit_num - 1)) ~= 0 then
                description = description .. name .. " "
            end
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, trim(description)))
    elseif attribute_id == 4 then
        local nameAttribute = "VoIP configuration method used"
        local method = attr_bytes:uint()
        local method_table = {
            [0] = "Do not configure – ONU default", [1] = "OMCI", [2] = "Configuration file retrieval",
            [3] = "BBF TR-069", [4] = "IETF sipping config framework", [5] = "BBF TR-369"
        }
        local description = method_table[method] or (method >= 6 and method <= 240 and "Reserved by ITU-T") or
                            (method >= 241 and method <= 255 and "Reserved for proprietary vendor configuration methods") or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, method, description))
    elseif attribute_id == 5 then
        local nameAttribute = "VoIP configuration address pointer"
        local address_pointer = attr_bytes:uint()
        local description = (address_pointer == 0xFFFF) and "No address defined" or string.format("Address ME pointer: %d", address_pointer)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, address_pointer, description))
    elseif attribute_id == 6 then
        local nameAttribute = "VoIP configuration state"
        local state = attr_bytes:uint()
        local state_table = {
            [0] = "Inactive: configuration retrieval has not been attempted", [1] = "Active: configuration was retrieved",
            [2] = "Initializing: configuration is now being retrieved", [3] = "Fault: configuration retrieval process failed"
        }
        local description = state_table[state] or "Reserved"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, state, description))
    elseif attribute_id == 7 then
        local nameAttribute = "Retrieve profile"
        local action = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (Action triggered)", attribute_id, nameAttribute, action))
    elseif attribute_id == 8 then
        local nameAttribute = "Profile version"
        local version = attr_bytes:string()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, version))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute (%s)", attribute_id, bytes_to_hex(attr_bytes)))
    end
end

---> ATTRIBUTS OF ME 141 | me_class:uint() == 141 me_class_name == "Voip Line Status"
local function dissect_voip_line_status(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Voip codec used"
        local codec = attr_bytes:uint()
        local codec_table = {
            [0] = "PCMU", [1] = "Reserved", [2] = "Reserved", [3] = "GSM",
            [4] = "ITU-T G.723", [5] = "DVI4, 8 kHz", [6] = "DVI4, 16 kHz",
            [7] = "LPC", [8] = "PCMA", [9] = "ITU-T G.722", [10] = "L16, 2 channels",
            [11] = "L16, 1 channel", [12] = "QCELP", [13] = "CN", [14] = "MPA",
            [15] = "ITU-T G.728", [16] = "DVI4, 11.025 kHz", [17] = "DVI4, 22.050 kHz",
            [18] = "ITU-T G.729"
        }
        local description = codec_table[codec] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, codec, description))
    elseif attribute_id == 2 then
        local nameAttribute = "Voip voice server status"
        local status = attr_bytes:uint()
        local status_table = {
            [0] = "None/initial", [1] = "Registered", [2] = "In session",
            [3] = "Failed registration – icmp error", [4] = "Failed registration – failed tcp",
            [5] = "Failed registration – failed authentication", [6] = "Failed registration – timeout",
            [7] = "Failed registration – server fail code", [8] = "Failed invite – icmp error",
            [9] = "Failed invite – failed tcp", [10] = "Failed invite – failed authentication",
            [11] = "Failed invite – timeout", [12] = "Failed invite – server fail code",
            [13] = "Port not configured", [14] = "Config done", [15] = "Disabled by switch"
        }
        local description = status_table[status] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, status, description))
    elseif attribute_id == 3 then
        local nameAttribute = "Voip port session type"
        local session_type = attr_bytes:uint()
        local session_table = {
            [0] = "Idle/none", [1] = "2way", [2] = "3way",
            [3] = "Fax/modem", [4] = "Telemetry", [5] = "Conference"
        }
        local description = session_table[session_type] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, session_type, description))
    elseif attribute_id == 4 then
        local nameAttribute = "Voip call 1 packet period"
        local packet_period = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d ms", attribute_id, nameAttribute, packet_period))
    elseif attribute_id == 5 then
        local nameAttribute = "Voip call 2 packet period"
        local packet_period = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d ms", attribute_id, nameAttribute, packet_period))
    elseif attribute_id == 6 then
        local nameAttribute = "Voip call 1 dest addr"
        local dest_addr = attr_bytes:string()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, dest_addr))
    elseif attribute_id == 7 then
        local nameAttribute = "Voip call 2 dest addr"
        local dest_addr = attr_bytes:string()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, dest_addr))
    elseif attribute_id == 8 then
        local nameAttribute = "Voip line state"
        local line_state = attr_bytes:uint()
        local line_state_table = {
            [0] = "Idle, on-hook", [1] = "Off-hook dial tone", [2] = "Dialling",
            [3] = "Ringing or FSK alerting/data", [4] = "Audible ringback", [5] = "Connecting",
            [6] = "Connected", [7] = "Disconnecting, audible indication", [8] = "ROH, no tone",
            [9] = "ROH with tone", [10] = "Unknown or undefined"
        }
        local description = line_state_table[line_state] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, line_state, description))
    elseif attribute_id == 9 then
        local nameAttribute = "Emergency call status"
        local status = attr_bytes:uint()
        local description = status == 0 and "No emergency call in progress" or "Emergency call in progress"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, status, description))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute (%s)", attribute_id, bytes_to_hex(attr_bytes)))
    end
end

-- Dissection function for Authentication Security Method (ME ID 148)
local function dissect_authentication_security_method(content_subtree, attr_bytes, attribute_id)
    local i = attribute_id
    if i == 1 then
        local attr_list = { [0] = "DISABLE", [1] = "MD5", [3] = "Validate using basic authentication as defined in [IETF RFC 2617]"}
        local desc = attr_list[attr_bytes:uint()] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": Validation scheme = " .. desc .. " (" .. attr_bytes .. ")")
    elseif i == 2 then
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": Username 1 = " .. Userdata2String(attr_bytes))
    elseif i == 3 then
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": Password = " .. Userdata2String(attr_bytes))
    elseif i == 4 then
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": Realm = " .. Userdata2String(attr_bytes))
    elseif i == 5 then
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": Username 2 = " .. Userdata2String(attr_bytes))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", i))
    end
end

-- Dissection function for Extended VLAN Tagging Operation Configuration Data (ME ID 171)
local function dissect_extended_vlan_tagging_operation_configuration_data(content_subtree, attr_bytes, attribute_id)
    local i = attribute_id
    if i == 6 then
        local nameAttribute = "Received Frame VLAN Tagging Operation Table"
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. nameAttribute .. " = (" .. bytes_to_hex(attr_bytes) .. ")")

        -- Define the fields, excluding paddings
        local fields = {
            {name = "Filter Outer Priority", length = 4},
            {name = "Filter Outer VID", length = 13},
            {name = "Filter Outer TPID/DEI", length = 3},
            {name = "Filter Inner Priority", length = 4},
            {name = "Filter Inner VID", length = 13},
            {name = "Filter Inner TPID/DEI", length = 3},
            {name = "Filter Ethertype", length = 4},
            {name = "Filter Extended Criteria", length = 8},
            {name = "Treatment Tags to Remove", length = 2},
            {name = "Treatment Outer Priority", length = 4},
            {name = "Treatment Outer VID", length = 13},
            {name = "Treatment Outer TPID/DEI", length = 3},
            {name = "Treatment Inner Priority", length = 4},
            {name = "Treatment Inner VID", length = 13},
            {name = "Treatment Inner TPID/DEI", length = 3}
        }

        -- Dissect the fields within the Received Frame VLAN Tagging Operation Table
        local offsetBit = 0
        for _, field in ipairs(fields) do
            local bitValue = attr_bytes:bitfield(offsetBit, field.length)
            if string.find(field.name, "TPID") then
                content_subtree:add(attr_bytes, string.format("  %s: (0x%s)", field.name, int_to_hex(bitValue, field.length)))
            else
                content_subtree:add(attr_bytes, string.format("  %s: (%d)", field.name, bitValue))
            end
            offsetBit = offsetBit + field.length

            -- Skip padding bits
            if field.name == "Filter Outer TPID/DEI" or field.name == "Treatment Outer TPID/DEI" then
                offsetBit = offsetBit + 12  -- 12 bits padding
            elseif field.name == "Treatment Tags to Remove" then
                offsetBit = offsetBit + 10  -- 10 bits padding
            end
        end
    elseif i == 5 then
        local nameAttribute = "Downstream mode"
        local value = attr_bytes:uint()
        local description = get_downstream_mode_description(value)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", i, nameAttribute, value, description))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. omci_def[171][i].attname .. " = (" .. bytes_to_hex(attr_bytes) .. ")")
    end
end

--> ATTRIBUTS OF ME 256 | me_class:uint() == 256 me_class_name == "ONU-G"
local function dissect_onu_g(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Vendor ID"
        local vendor_id = attr_bytes:string()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, vendor_id))
    elseif attribute_id == 2 then
        local nameAttribute = "Version"
        local version = attr_bytes:string()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, version))
    elseif attribute_id == 3 then
        local nameAttribute = "Serial number"
        local vendor_part = attr_bytes:range(0, 4):string()
        local serial_part = attr_bytes:range(4, 4)
        local serial_number = string.format("%s%s", vendor_part, serial_part:bytes():tohex())
		content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, serial_number))
    elseif attribute_id == 4 then
        local nameAttribute = "Traffic management option"
        local traffic_option = attr_bytes:uint()
        local traffic_option_table = {
            [0] = "Priority controlled and flexibly scheduled upstream traffic",
            [1] = "Rate controlled upstream traffic",
            [2] = "Priority and rate controlled"
        }
        local description = traffic_option_table[traffic_option] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, traffic_option, description))
    elseif attribute_id == 5 then
        local nameAttribute = "Deprecated"
        local deprecated = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (Deprecated)", attribute_id, nameAttribute, deprecated))
    elseif attribute_id == 6 then
        local nameAttribute = "Battery backup"
        local battery_backup = attr_bytes:uint()
        local description = (battery_backup == 1) and "Enabled" or "Disabled"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, battery_backup, description))
    elseif attribute_id == 7 then
        local nameAttribute = "Administrative state"
        local admin_state = attr_bytes:uint()
        local description = (admin_state == 1) and "Locked" or "Unlocked"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, admin_state, description))
    elseif attribute_id == 8 then
        local nameAttribute = "Operational state"
        local oper_state = attr_bytes:uint()
        local description = (oper_state == 1) and "Disabled" or "Enabled"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, oper_state, description))
    elseif attribute_id == 9 then
        local nameAttribute = "ONU survival time"
        local survival_time = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d ms", attribute_id, nameAttribute, survival_time))
    elseif attribute_id == 10 then
        local nameAttribute = "Logical ONU ID"
        local logical_onu_id = attr_bytes:string()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, logical_onu_id))
    elseif attribute_id == 11 then
        local nameAttribute = "Logical password"
        local logical_password = attr_bytes:string()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, logical_password))
    elseif attribute_id == 12 then
        local nameAttribute = "Credentials status"
        local status = attr_bytes:uint()
        local status_table = {
            [0] = "Initial state, status indeterminate",
            [1] = "Successful authentication",
            [2] = "Logical ONU ID (LOID) error",
            [3] = "Password error",
            [4] = "Duplicate LOID"
        }
        local description = status_table[status] or "Reserved"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (%s)", attribute_id, nameAttribute, status, description))
    elseif attribute_id == 13 then
        local nameAttribute = "Extended TC-layer options"
        local options = attr_bytes:uint()
        local option_table = {
            [1] = "Annex C of [ITU-T G.984.3], PON-ID maintenance",
            [2] = "Annex D of [ITU-T G.984.3], PLOAM channel enhancements: swift_POPUP and Ranging_adjustment messages"
        }
        local description = ""
        for bit_num, name in pairs(option_table) do
            if bit.band(options, bit.lshift(1, bit_num - 1)) ~= 0 then
                description = description .. name .. " "
            end
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, trim(description)))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute (%s)", attribute_id, bytes_to_hex(attr_bytes)))
    end
end

--> ATTRIBUTS OF ME 257 | me_class:uint() == 257 me_class_name == "ONU2-G"
local function dissect_onu2_g(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Equipment ID"
        local equipment_id = attr_bytes:stringz()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, equipment_id))
    elseif attribute_id == 2 then
        local nameAttribute = "OMCC version"
        local omcc_version_code = attr_bytes:uint()
        local omcc_version_desc = omcc_versions[omcc_version_code] or string.format("Unknown (0x%02x)", omcc_version_code)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, omcc_version_desc))
    elseif attribute_id == 3 then
        local nameAttribute = "Vendor product code"
        local vendor_product_code = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = 0x%04x", attribute_id, nameAttribute, vendor_product_code))
	elseif attribute_id == 4 then
		local nameAttribute = "Security capability"
		local security_capability = attr_bytes:uint()
		local capability_desc = security_capabilities[security_capability] or "Unknown"
		content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, capability_desc))
	elseif attribute_id == 5 then
		local nameAttribute = "Security mode"
		local security_mode = attr_bytes:uint()
		local mode_desc = security_modes[security_mode] or "Unknown"
		content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, mode_desc))
    elseif attribute_id == 6 then
        local nameAttribute = "Total priority queue number"
        local total_priority_queue_number = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, total_priority_queue_number))
    elseif attribute_id == 7 then
        local nameAttribute = "Total traffic scheduler number"
        local total_traffic_scheduler_number = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, total_traffic_scheduler_number))
    elseif attribute_id == 8 then
        local nameAttribute = "Deprecated"
        local deprecated = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, deprecated))
    elseif attribute_id == 9 then
        local nameAttribute = "Total GEM port-ID number"
        local total_gem_port_id_number = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, total_gem_port_id_number))
    elseif attribute_id == 10 then
        local nameAttribute = "SysUpTime"
        local sys_uptime = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, sys_uptime))
    elseif attribute_id == 11 then
        local nameAttribute = "Connectivity capability"
        local connectivity_cap = attr_bytes:uint()
        local cap_desc = ""
        for i = 1, 8 do
            if bit.band(connectivity_cap, bit.lshift(1, i - 1)) ~= 0 then
                cap_desc = cap_desc .. ", " .. connectivity_capability[i]
            end
        end
        if cap_desc ~= "" then
            cap_desc = cap_desc:sub(3) -- Remove leading comma and space
        else
            cap_desc = "No capabilities"
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, cap_desc))
    elseif attribute_id == 12 then
        local nameAttribute = "Current connectivity mode"
        local current_mode = attr_bytes:uint()
        local mode_desc = current_connectivity_modes[current_mode] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, mode_desc))
    elseif attribute_id == 13 then
        local nameAttribute = "Quality of service (QoS) configuration flexibility"
        local qos_flexibility = attr_bytes:uint()
        local flexibility_desc = ""
        for i = 1, 16 do
            if bit.band(qos_flexibility, bit.lshift(1, i - 1)) ~= 0 then
                flexibility_desc = flexibility_desc .. ", " .. qos_configuration_flexibility[i]
            end
        end
        if flexibility_desc ~= "" then
            flexibility_desc = flexibility_desc:sub(3) -- Remove leading comma and space
        else
            flexibility_desc = "No flexibility"
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = Option: %s, are ON", attribute_id, nameAttribute, flexibility_desc))
    elseif attribute_id == 14 then
        local nameAttribute = "Priority queue scale factor"
        local priority_queue_scale_factor = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, priority_queue_scale_factor))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for T-CONT (ME ID 262)
local function dissect_t_cont(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Alloc-ID"
        local alloc_id = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, alloc_id))
    elseif attribute_id == 2 then
        local nameAttribute = "Deprecated"
        local deprecated_value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, deprecated_value))
    elseif attribute_id == 3 then
        local nameAttribute = "Policy"
        local policy = attr_bytes:uint()
        local policy_desc = {
            [0] = "Null",
            [1] = "Strict priority",
            [2] = "WRR – Weighted round robin"
        }
        local desc = policy_desc[policy] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, policy))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for ANI-G (ME ID 263)
local function dissect_ani_g(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "SR indication"
        local sr_indication = attr_bytes:uint()
        local sr_desc = sr_indication == 1 and "True" or "False"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, sr_desc))
    elseif attribute_id == 2 then
        local nameAttribute = "Total T-CONT number"
        local total_tcont_number = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, total_tcont_number))
    elseif attribute_id == 3 then
        local nameAttribute = "GEM block length"
        local gem_block_length = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d bytes", attribute_id, nameAttribute, gem_block_length))
    elseif attribute_id == 4 then
        local nameAttribute = "Piggyback DBA reporting"
        local piggyback_dba = attr_bytes:uint()
        local piggyback_desc = {
            [0] = "Mode 0 only",
            [1] = "Modes 0 and 1",
            [4] = "Piggyback DBA reporting not supported"
        }
        local desc = piggyback_desc[piggyback_dba] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 5 then
        local nameAttribute = "Deprecated"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, attr_bytes:uint()))
    elseif attribute_id == 6 then
        local nameAttribute = "Signal fail (SF) threshold"
        local sf_threshold = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = 10^-%d", attribute_id, nameAttribute, sf_threshold))
    elseif attribute_id == 7 then
        local nameAttribute = "Signal degrade (SD) threshold"
        local sd_threshold = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = 10^-%d", attribute_id, nameAttribute, sd_threshold))
    elseif attribute_id == 8 then
        local nameAttribute = "Alarm-reporting Control (ARC)"
        local value = attr_bytes:uint()
        local desc = arc_table[value] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 9 then
        local nameAttribute = "ARC Interval"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, value))
    elseif attribute_id == 10 then
        local nameAttribute = "Optical signal level"
        local optical_signal_level = attr_bytes:int()
        local optical_signal_level_dbm = optical_signal_level * 0.002
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %.3f dBm", attribute_id, nameAttribute, optical_signal_level_dbm))
    elseif attribute_id == 11 then
        local nameAttribute = "Lower optical threshold"
        local optical_threshold = attr_bytes:int()
        local desc = optical_threshold == 0xFF and "Selects ONU's internal policy (0xFF)" or string.format("%.1f dBm", optical_threshold / 2.0)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 12 then
        local nameAttribute = "Upper optical threshold"
        local optical_threshold = attr_bytes:int()
        local desc = optical_threshold == 0xFF and "Selects ONU's internal policy (0xFF)" or string.format("%.1f dBm", optical_threshold / 2.0)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 13 then
        local nameAttribute = "ONU response time"
        local response_time = attr_bytes:uint()
        local desc = response_time == 0 and "Null, function not supported" or string.format("%d ns", response_time)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 14 then
        local nameAttribute = "Transmit optical level"
        local optical_level = attr_bytes:int()
        local optical_level_dbm = optical_level * 0.002
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %.3f dBm", attribute_id, nameAttribute, optical_level_dbm))
    elseif attribute_id == 15 then
        local nameAttribute = "Lower transmit power threshold"
        local power_threshold = attr_bytes:int()
        local power_threshold_dbm = power_threshold / 2.0
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %.1f dBm", attribute_id, nameAttribute, power_threshold_dbm))
    elseif attribute_id == 16 then
        local nameAttribute = "Upper transmit power threshold"
        local power_threshold = attr_bytes:int()
        local power_threshold_dbm = power_threshold / 2.0
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %.1f dBm", attribute_id, nameAttribute, power_threshold_dbm))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for GEM Interworking Termination Point (ME ID 266)
local function dissect_gem_interworking_tp(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "GEM port network CTP connectivity pointer"
        local ctp_connectivity_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, ctp_connectivity_pointer))
    elseif attribute_id == 2 then
        local nameAttribute = "Interworking option"
        local interworking_option = attr_bytes:uint()
        local interworking_option_desc = {
            [0] = "Circuit-emulated TDM",
            [1] = "MAC bridged LAN",
            [2] = "Reserved",
            [3] = "Reserved",
            [4] = "Video return path",
            [5] = "IEEE 802.1p mapper",
            [6] = "Downstream broadcast",
            [7] = "MPLS PW TDM service"
        }
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, interworking_option_desc[interworking_option] or "Unknown", interworking_option))
    elseif attribute_id == 3 then
        local nameAttribute = "Service profile pointer"
        local service_profile_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, service_profile_pointer))
    elseif attribute_id == 4 then
        local nameAttribute = "Interworking termination point pointer"
        local interworking_tp_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, interworking_tp_pointer))
    elseif attribute_id == 5 then
        local nameAttribute = "PPTP counter"
        local pptp_counter = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, pptp_counter))
    elseif attribute_id == 6 then
        local nameAttribute = "Operational state"
        local operational_state = attr_bytes:uint()
        local operational_state_desc = {
            [0] = "Enabled",
            [1] = "Disabled"
        }
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, operational_state_desc[operational_state] or "Unknown", operational_state))
    elseif attribute_id == 7 then
        local nameAttribute = "GAL profile pointer"
        local gal_profile_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, gal_profile_pointer))
    elseif attribute_id == 8 then
        local nameAttribute = "GAL loopback configuration"
        local gal_loopback_configuration = attr_bytes:uint()
        local gal_loopback_desc = {
            [0] = "No loopback",
            [1] = "Loopback of downstream traffic after GAL"
        }
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, gal_loopback_desc[gal_loopback_configuration] or "Unknown", gal_loopback_configuration))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for UNI-G (ME ID 264)
local function dissect_uni_g(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Deprecated"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (ignored)", attribute_id, nameAttribute, value))
    elseif attribute_id == 2 then
        local nameAttribute = "Administrative state"
        local value = attr_bytes:uint()
        local desc = administrative_state_table[value] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 3 then
        local nameAttribute = "Management capability"
        local value = attr_bytes:uint()
        local desc = management_capability_table[value] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, desc))
    elseif attribute_id == 4 then
        local nameAttribute = "Non-OMCI management identifier"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, value))
    elseif attribute_id == 5 then
        local nameAttribute = "Relay agent options"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, value))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for GEM Port Network CTP (ME ID 268)
local function dissect_gem_port_network_ctp(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Port-ID"
        local port_id = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = 0x%04X (%d)", attribute_id, nameAttribute, port_id, port_id))
    elseif attribute_id == 2 then
        local nameAttribute = "T-CONT pointer"
        local tcont_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = 0x%04X (%d)", attribute_id, nameAttribute, tcont_pointer, tcont_pointer))
    elseif attribute_id == 3 then
        local nameAttribute = "Direction"
        local direction = attr_bytes:uint()
        local direction_descriptions = {
            [1] = "UNI-to-ANI",
            [2] = "ANI-to-UNI",
            [3] = "Bidirectional"
        }
        local desc = direction_descriptions[direction] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, direction))
    elseif attribute_id == 4 then
        local nameAttribute = "Traffic management pointer for upstream"
        local traffic_mgmt_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = 0x%04X (%d)", attribute_id, nameAttribute, traffic_mgmt_pointer, traffic_mgmt_pointer))
    elseif attribute_id == 5 then
        local nameAttribute = "Traffic descriptor profile pointer for upstream"
        local traffic_desc_pointer_upstream = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = 0x%04X (%d)", attribute_id, nameAttribute, traffic_desc_pointer_upstream, traffic_desc_pointer_upstream))
    elseif attribute_id == 6 then
        local nameAttribute = "UNI counter"
        local uni_counter = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, uni_counter))
    elseif attribute_id == 7 then
        local nameAttribute = "Priority queue pointer for downstream"
        local priority_queue_pointer_downstream = attr_bytes:uint()
        local desc = priority_queue_pointer_downstream == 0xFFFF and "Null pointer" or string.format("Pointer: 0x%04X", priority_queue_pointer_downstream)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, priority_queue_pointer_downstream))
    elseif attribute_id == 8 then
        local nameAttribute = "Encryption state"
        local encryption_state = attr_bytes:uint()
        local desc = security_capability[encryption_state] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, encryption_state))
    elseif attribute_id == 9 then
        local nameAttribute = "Traffic descriptor profile pointer for downstream"
        local traffic_desc_pointer_downstream = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = 0x%04X (%d)", attribute_id, nameAttribute, traffic_desc_pointer_downstream, traffic_desc_pointer_downstream))
    elseif attribute_id == 10 then
        local nameAttribute = "Encryption key ring"
        local encryption_key_ring = attr_bytes:uint()
        local encryption_key_ring_descriptions = {
            [0] = "No encryption",
            [1] = "Unicast payload encryption in both directions",
            [2] = "Broadcast (multicast) encryption",
            [3] = "Unicast encryption, downstream only"
        }
        local desc = encryption_key_ring_descriptions[encryption_key_ring] or "Reserved"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, encryption_key_ring))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for GAL Ethernet Profile (ME ID 272)
local function dissect_gal_ethernet_profile(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Maximum GEM payload size"
        local value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d bytes", attribute_id, nameAttribute, value))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for Priority Queue-G (ME ID 277)
local function dissect_priority_queue_g(content_subtree, attr_bytes, attribute_id, me_instance)
    if attribute_id == 1 then
        local nameAttribute = "Queue configuration option"
        local queue_config_option = attr_bytes:uint()
        local desc = queue_config_option == 1 and "Shared buffer" or "Individual buffer"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, queue_config_option))
    elseif attribute_id == 2 then
        local nameAttribute = "Maximum queue size"
        local max_queue_size = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d bytes", attribute_id, nameAttribute, max_queue_size))
    elseif attribute_id == 3 then
        local nameAttribute = "Allocated queue size"
        local allocated_queue_size = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d bytes", attribute_id, nameAttribute, allocated_queue_size))
    elseif attribute_id == 4 then
        local nameAttribute = "Discard-block counter reset interval"
        local reset_interval = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d ms", attribute_id, nameAttribute, reset_interval))
    elseif attribute_id == 5 then
        local nameAttribute = "Threshold value for discarded blocks due to buffer overflow"
        local threshold_value = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d bytes", attribute_id, nameAttribute, threshold_value))
    elseif attribute_id == 6 then
        local nameAttribute = "Related port"
        local direction = bit.band(me_instance:uint(), 0x8000) ~= 0
        if direction then
            -- Upstream queue
            local slot = attr_bytes(0, 1):uint()
            local tcont_number = attr_bytes(1, 1):uint()
            local priority = attr_bytes(2, 2):uint()
            content_subtree:add(attr_bytes, string.format("%2.2d: %s = Slot: %d, T-CONT: %d, Priority: %d", attribute_id, nameAttribute, slot, tcont_number, priority))
        else
            -- Downstream queue
            local slot = attr_bytes(0, 1):uint()
            local port_number = attr_bytes(1, 1):uint()
            local priority = attr_bytes(2, 2):uint()
            content_subtree:add(attr_bytes, string.format("%2.2d: %s = Slot: %d, Port: %d, Priority: %d", attribute_id, nameAttribute, slot, port_number, priority))
        end
    elseif attribute_id == 7 then
        local nameAttribute = "Traffic scheduler pointer"
        local scheduler_pointer = attr_bytes:uint()
        local desc = scheduler_pointer == 0xFFFF and "Null pointer" or string.format("Pointer: 0x%04X", scheduler_pointer)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, scheduler_pointer))
    elseif attribute_id == 8 then
        local nameAttribute = "Weight"
        local weight = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, weight))
    elseif attribute_id == 9 then
        local nameAttribute = "Back pressure operation"
        local back_pressure_op = attr_bytes:uint()
        local desc = back_pressure_op == 1 and "Disabled" or "Enabled"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, back_pressure_op))
    elseif attribute_id == 10 then
        local nameAttribute = "Back pressure time"
        local back_pressure_time = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d µs", attribute_id, nameAttribute, back_pressure_time))
    elseif attribute_id == 11 then
        local nameAttribute = "Back pressure occur queue threshold"
        local occur_queue_threshold = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d bytes", attribute_id, nameAttribute, occur_queue_threshold))
    elseif attribute_id == 12 then
        local nameAttribute = "Back pressure clear queue threshold"
        local clear_queue_threshold = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d bytes", attribute_id, nameAttribute, clear_queue_threshold))
    elseif attribute_id == 13 then
        local nameAttribute = "Packet drop queue thresholds"
        local min_green_threshold = attr_bytes(0, 2):uint()
        local max_green_threshold = attr_bytes(2, 2):uint()
        local min_yellow_threshold = attr_bytes(4, 2):uint()
        local max_yellow_threshold = attr_bytes(6, 2):uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = Min Green: %d bytes, Max Green: %d bytes, Min Yellow: %d bytes, Max Yellow: %d bytes", attribute_id, nameAttribute, min_green_threshold, max_green_threshold, min_yellow_threshold, max_yellow_threshold))
    elseif attribute_id == 14 then
        local nameAttribute = "Packet drop max_p"
        local green_max_p = attr_bytes(0, 1):uint()
        local yellow_max_p = attr_bytes(1, 1):uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = Green max_p: %d, Yellow max_p: %d", attribute_id, nameAttribute, green_max_p, yellow_max_p))
    elseif attribute_id == 15 then
        local nameAttribute = "Queue drop w_q"
        local queue_drop_w_q = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, queue_drop_w_q))
    elseif attribute_id == 16 then
        local nameAttribute = "Drop precedence colour marking"
        local drop_precedence = attr_bytes:uint()
        local drop_precedence_descriptions = {
            [0] = "No marking (treat all packets as green)",
            [1] = "Internal marking (from traffic descriptor ME)",
            [2] = "DEI [IEEE 802.1ad]",
            [3] = "PCP 8P0D [IEEE 802.1ad]",
            [4] = "PCP 7P1D [IEEE 802.1ad]",
            [5] = "PCP 6P2D [IEEE 802.1ad]",
            [6] = "PCP 5P3D [IEEE 802.1ad]",
            [7] = "DSCP AF class [IETF RFC 2597]"
        }
        local desc = drop_precedence_descriptions[drop_precedence] or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, drop_precedence))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for Traffic Scheduler (ME ID 278)
local function dissect_traffic_scheduler(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "T-CONT pointer"
        local t_cont_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, t_cont_pointer))
    elseif attribute_id == 2 then
        local nameAttribute = "Traffic scheduler pointer"
        local traffic_scheduler_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, traffic_scheduler_pointer))
    elseif attribute_id == 3 then
        local nameAttribute = "Policy"
        local policy = attr_bytes:uint()
        local policy_desc = {
            [0] = "Null",
            [1] = "Strict priority",
            [2] = "WRR (weighted round robin)"
        }
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, policy_desc[policy] or "Unknown", policy))
    elseif attribute_id == 4 then
        local nameAttribute = "Priority/weight"
        local priority_weight = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, priority_weight))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for Multicast GEM Interworking Termination Point (ME ID 281)
local function dissect_multicast_gem_iw_tp(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "GEM port network CTP connectivity pointer"
        local ctp_connectivity_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, ctp_connectivity_pointer))
    elseif attribute_id == 2 then
        local nameAttribute = "Interworking option"
        local interworking_option = attr_bytes:uint()
        local interworking_option_desc = {
            [0] = "No-op or don't care",
            [1] = "MAC bridged LAN",
            [3] = "Reserved",
            [5] = "IEEE 802.1p mapper"
        }
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, interworking_option_desc[interworking_option] or "Unknown", interworking_option))
    elseif attribute_id == 3 then
        local nameAttribute = "Service profile pointer"
        local service_profile_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, service_profile_pointer))
    elseif attribute_id == 4 then
        local nameAttribute = "Not used 1"
        local not_used_1 = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, not_used_1))
    elseif attribute_id == 5 then
        local nameAttribute = "PPTP counter"
        local pptp_counter = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, pptp_counter))
    elseif attribute_id == 6 then
        local nameAttribute = "Operational state"
        local operational_state = attr_bytes:uint()
        local operational_state_desc = {
            [0] = "Enabled",
            [1] = "Disabled"
        }
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, operational_state_desc[operational_state] or "Unknown", operational_state))
    elseif attribute_id == 7 then
        local nameAttribute = "GAL profile pointer"
        local gal_profile_pointer = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, gal_profile_pointer))
    elseif attribute_id == 8 then
        local nameAttribute = "Not used 2"
        local not_used_2 = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, not_used_2))
    elseif attribute_id == 9 then
        local nameAttribute = "IPv4 multicast address table"
        local num_entries = math.floor(attr_bytes:len() / 12)
        local ipv4_multicast_table = content_subtree:add(attr_bytes, string.format("%2.2d: %s", attribute_id, nameAttribute))
        for i = 0, num_entries - 1 do
            local entry_offset = i * 12
            local entry = attr_bytes(entry_offset, 12)
            local gem_port_id = entry(0, 2):uint()
            local secondary_key = entry(2, 2):uint()
            local ip_da_range_start = entry(4, 4):ipv4()
            local ip_da_range_stop = entry(8, 4):ipv4()
            ipv4_multicast_table:add(entry, string.format("Entry %d: GEM port-ID = %d, Secondary key = %d, IP DA range start = %s, IP DA range stop = %s", i+1, gem_port_id, secondary_key, ip_da_range_start, ip_da_range_stop))
        end
    elseif attribute_id == 10 then
        local nameAttribute = "IPv6 multicast address table"
        local num_entries = math.floor(attr_bytes:len() / 24)
        local ipv6_multicast_table = content_subtree:add(attr_bytes, string.format("%2.2d: %s", attribute_id, nameAttribute))
        for i = 0, num_entries - 1 do
            local entry_offset = i * 24
            local entry = attr_bytes(entry_offset, 24)
            local gem_port_id = entry(0, 2):uint()
            local secondary_key = entry(2, 2):uint()
            local ls_ip_da_range_start = entry(4, 4):ipv6()
            local ls_ip_da_range_stop = entry(8, 4):ipv6()
            local ms_ip_da = entry(12, 12):ipv6()
            ipv6_multicast_table:add(entry, string.format("Entry %d: GEM port-ID = %d, Secondary key = %d, LS IP DA range start = %s, LS IP DA range stop = %s, MS IP DA = %s", i+1, gem_port_id, secondary_key, ls_ip_da_range_start, ls_ip_da_range_stop, ms_ip_da))
        end
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for Multicast Operations Profile (ME ID 309)
local function dissect_multicast_operations_profile(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "IGMP version"
        local igmp_version = attr_bytes:uint()
        local igmp_version_str = "Reserved (" .. igmp_version .. ")"
        if igmp_version == 1 then igmp_version_str = "IGMP version 1 (1)"
        elseif igmp_version == 2 then igmp_version_str = "IGMP version 2 (2)"
        elseif igmp_version == 3 then igmp_version_str = "IGMP version 3 (3)"
        elseif igmp_version == 16 then igmp_version_str = "MLD version 1 (16)"
        elseif igmp_version == 17 then igmp_version_str = "MLD version 2 (17)"
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, igmp_version_str))
    elseif attribute_id == 2 then
        local nameAttribute = "IGMP function"
        local igmp_function = attr_bytes:uint()
        local igmp_function_str = "Unknown (" .. igmp_function .. ")"
        if igmp_function == 0 then igmp_function_str = "Transparent IGMP snooping (0)"
        elseif igmp_function == 1 then igmp_function_str = "Snooping with proxy reporting (1)"
        elseif igmp_function == 2 then igmp_function_str = "IGMP proxy (2)"
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, igmp_function_str))
    elseif attribute_id == 3 then
        local nameAttribute = "Immediate leave"
        local immediate_leave = attr_bytes:uint()
        local immediate_leave_str = "Unknown (" .. immediate_leave .. ")"
        if immediate_leave == 0 then immediate_leave_str = "Disabled (0)"
        elseif immediate_leave == 1 then immediate_leave_str = "Enabled (1)"
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, immediate_leave_str))
    elseif attribute_id == 4 then
        local nameAttribute = "Upstream IGMP TCI"
        local upstream_igmp_tci = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, upstream_igmp_tci))
    elseif attribute_id == 5 then
        local nameAttribute = "Upstream IGMP tag control"
        local upstream_igmp_tag_control = attr_bytes:uint()
        local upstream_igmp_tag_control_str = "Reserved (" .. upstream_igmp_tag_control .. ")"
        if upstream_igmp_tag_control == 0 then upstream_igmp_tag_control_str = "Pass upstream IGMP/MLD traffic transparently (0)"
        elseif upstream_igmp_tag_control == 1 then upstream_igmp_tag_control_str = "Add a VLAN tag to upstream IGMP/MLD traffic (1)"
        elseif upstream_igmp_tag_control == 2 then upstream_igmp_tag_control_str = "Replace the entire TCI on upstream IGMP/MLD traffic (2)"
        elseif upstream_igmp_tag_control == 3 then upstream_igmp_tag_control_str = "Replace only the VLAN ID on upstream IGMP/MLD traffic (3)"
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, upstream_igmp_tag_control_str))
    elseif attribute_id == 6 then
        local nameAttribute = "Upstream IGMP rate"
        local upstream_igmp_rate = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d messages/second", attribute_id, nameAttribute, upstream_igmp_rate))
    elseif attribute_id == 7 then
        local nameAttribute = "Dynamic Access Control List Table"
        local row_size = 24
        local row_parts = attr_bytes:len() / row_size
    
        local content_subtree = content_subtree:add(attr_bytes, string.format("%2.2d: %s", attribute_id, nameAttribute))
    
        for i = 0, row_parts - 1 do
            local start = i * row_size
            local row = attr_bytes(start, row_size)
    
            -- Extract the 2-byte Table Control field
            local table_control = row(0, 2):uint()
            local set_ctrl = bit32.band(bit32.rshift(table_control, 14), 0x03)
            local row_part_id = bit32.band(bit32.rshift(table_control, 12), 0x03)
            local row_key = bit32.band(table_control, 0x07FF)
    
            -- Add basic row info
            local row_subtree = content_subtree:add(row, string.format("Row %d:", i + 1))
            row_subtree:add(row(0, 2), string.format("  Table Control: %d", table_control))
            row_subtree:add(row(0, 2), string.format("  Row Part ID: %d", row_part_id))
            row_subtree:add(row(0, 2), string.format("  Set Control: %d", set_ctrl))
            row_subtree:add(row(0, 2), string.format("  Row Key: %d", row_key))
    
            -- Dissect row part based on row_part_id
            if row_part_id == 0 then
                dissectRowPart0(row, row_subtree)
            elseif row_part_id == 1 then
                dissectRowPart1(row, row_subtree)
            elseif row_part_id == 2 then
                dissectRowPart2(row, row_subtree)
            else
                row_subtree:add(row(0, 2), string.format("  Invalid Row Part ID: %d", row_part_id))
            end
        end   
    elseif attribute_id == 8 then
        local nameAttribute = "Static access control list table"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s", attribute_id, nameAttribute))
    elseif attribute_id == 9 then
        local nameAttribute = "Lost groups list table"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s", attribute_id, nameAttribute))
    elseif attribute_id == 10 then
        local nameAttribute = "Robustness"
        local robustness = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, robustness))
    elseif attribute_id == 11 then
        local nameAttribute = "Querier IP address"
        local querier_ip_address = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %08x", attribute_id, nameAttribute, querier_ip_address))
    elseif attribute_id == 12 then
        local nameAttribute = "Query interval"
        local query_interval = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d seconds", attribute_id, nameAttribute, query_interval))
    elseif attribute_id == 13 then
        local nameAttribute = "Query max response time"
        local query_max_response_time = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (0.1 seconds units)", attribute_id, nameAttribute, query_max_response_time))
    elseif attribute_id == 14 then
        local nameAttribute = "Last member query interval"
        local last_member_query_interval = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d (0.1 seconds units)", attribute_id, nameAttribute, last_member_query_interval))
    elseif attribute_id == 15 then
        local nameAttribute = "Unauthorized join request behaviour"
        local unauthorized_join_request_behaviour = attr_bytes:uint()
        local unauthorized_join_request_behaviour_str = "Unknown (" .. unauthorized_join_request_behaviour .. ")"
        if unauthorized_join_request_behaviour == 0 then unauthorized_join_request_behaviour_str = "Silently discard (0)"
        elseif unauthorized_join_request_behaviour == 1 then unauthorized_join_request_behaviour_str = "Forward upstream (1)"
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, unauthorized_join_request_behaviour_str))
    elseif attribute_id == 16 then
        local nameAttribute = "Downstream IGMP and multicast TCI"
        local control_type = attr_bytes(0,1):uint()
        local vlan_id = attr_bytes(1,2):uint()
        local control_type_str = "Reserved (" .. control_type .. ")"
        if control_type == 0 then control_type_str = "Pass traffic transparently (0)"
        elseif control_type == 1 then control_type_str = "Strip outer VLAN tag (1)"
        elseif control_type == 2 then control_type_str = "Add tag (2)"
        elseif control_type == 3 then control_type_str = "Replace tag (3)"
        elseif control_type == 4 then control_type_str = "Replace only VLAN ID (4)"
        elseif control_type == 5 then control_type_str = "Add tag specified by VID (UNI) (5)"
        elseif control_type == 6 then control_type_str = "Replace tag specified by VID (UNI) (6)"
        elseif control_type == 7 then control_type_str = "Replace only VID specified by VID (UNI) (7)"
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s, VLAN ID = %04x", attribute_id, nameAttribute, control_type_str, vlan_id))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for Multicast Subscriber Config Info (ME ID 310)
local function dissect_multicast_subscriber_config_info(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "ME type"
        local me_type = attr_bytes:range(0, 1):uint()
        local me_type_str = me_type == 0 and "MAC bridge port config data" or me_type == 1 and "IEEE 802.1p mapper service profile" or "Unknown"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, me_type_str, me_type))
    elseif attribute_id == 2 then
        local nameAttribute = "Multicast operations profile pointer"
        local profile_pointer = attr_bytes:range(0, 2):uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, profile_pointer))
    elseif attribute_id == 3 then
        local nameAttribute = "Max simultaneous groups"
        local max_groups = attr_bytes:range(0, 2):uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, max_groups))
    elseif attribute_id == 4 then
        local nameAttribute = "Max multicast bandwidth"
        local max_bandwidth = attr_bytes:range(0, 4):uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, max_bandwidth))
    elseif attribute_id == 5 then
        local nameAttribute = "Bandwidth enforcement"
        local bandwidth_enforcement = attr_bytes:range(0, 1):uint()
        local bandwidth_enforcement_str = bandwidth_enforcement == 0 and "Disabled (0)" or "Enabled (1)"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, bandwidth_enforcement_str))
    elseif attribute_id == 6 then
        local nameAttribute = "Multicast service package table"
        local table_entries = attr_bytes:len() / 20
        local entries_str = {}
        for i = 0, table_entries - 1 do
            local offset = i * 20
            local table_control = attr_bytes:range(offset, 2):uint()
            local vid_uni = attr_bytes:range(offset + 2, 2):uint()
            local max_sim_groups = attr_bytes:range(offset + 4, 2):uint()
            local max_mcast_bandwidth = attr_bytes:range(offset + 6, 4):uint()
            local mcast_operations_profile_pointer = attr_bytes:range(offset + 10, 2):uint()
            local reserved = attr_bytes:range(offset + 12, 8):bytes():tohex()
            table.insert(entries_str, string.format("Table Entry %d: Table Control: %d, VID (UNI): %d, Max Simultaneous Groups: %d, Max Multicast Bandwidth: %d, Multicast Operations Profile Pointer: %d, Reserved: %s", i + 1, table_control, vid_uni, max_sim_groups, max_mcast_bandwidth, mcast_operations_profile_pointer, reserved))
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, table.concat(entries_str, "; ")))
    elseif attribute_id == 7 then
        local nameAttribute = "Allowed preview groups table"
        local table_entries = attr_bytes:len() / 2
        local entries_str = {}
        for i = 0, table_entries - 1 do
            local offset = i * 2
            local table_control = attr_bytes:range(offset, 2):uint()
            table.insert(entries_str, string.format("Table Entry %d: Table Control: %d", i + 1, table_control))
        end
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, table.concat(entries_str, "; ")))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end



-- Dissection function for FEC PM History Data (ME ID 312)
local function dissect_fec_pm_history_data(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Interval end time"
        local interval_end_time = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, interval_end_time))
    elseif attribute_id == 2 then
        local nameAttribute = "Threshold data 1/2 ID"
        local threshold_data_id = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, threshold_data_id))
    elseif attribute_id == 3 then
        local nameAttribute = "Corrected bytes"
        local corrected_bytes = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, corrected_bytes))
    elseif attribute_id == 4 then
        local nameAttribute = "Corrected code words"
        local corrected_code_words = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, corrected_code_words))
    elseif attribute_id == 5 then
        local nameAttribute = "Uncorrectable code words"
        local uncorrectable_code_words = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, uncorrectable_code_words))
    elseif attribute_id == 6 then
        local nameAttribute = "Total code words"
        local total_code_words = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, total_code_words))
    elseif attribute_id == 7 then
        local nameAttribute = "FEC seconds"
        local fec_seconds = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, fec_seconds))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

--Dissection function for Ehanced Security Control
local function dissect_enhanced_security_control(content_subtree, attr_bytes, i)
    local nameAttribute = ""
    local value = nil
    local description = nil

    if i == 1 then
        nameAttribute = "OLT crypto capabilities"
        value = bytes_to_hex(attr_bytes)
    elseif i == 2 then
        nameAttribute = "OLT random challenge table"
        value = bytes_to_hex(attr_bytes)
    elseif i == 3 then
        nameAttribute = "OLT challenge status"
        value = attr_bytes:uint()
    elseif i == 4 then
        nameAttribute = "ONU selected crypto capabilities"
        value = attr_bytes:uint()
    elseif i == 5 then
        nameAttribute = "ONU random challenge table"
        value = bytes_to_hex(attr_bytes)
    elseif i == 6 then
        nameAttribute = "ONU authentication result table"
        value = bytes_to_hex(attr_bytes)
    elseif i == 7 then
        nameAttribute = "OLT authentication result table"
        value = bytes_to_hex(attr_bytes)
    elseif i == 8 then
        nameAttribute = "OLT result status"
        value = attr_bytes:uint()
    elseif i == 9 then
        nameAttribute = "ONU authentication status"
        value = attr_bytes:uint()
    elseif i == 10 then
        nameAttribute = "Master session key name"
        value = bytes_to_hex(attr_bytes)
    elseif i == 11 then
        nameAttribute = "Broadcast key table"
        value = bytes_to_hex(attr_bytes)
    elseif i == 12 then
        nameAttribute = "Effective key length"
        value = attr_bytes:uint()
    else
        nameAttribute = "Unknown attribute"
        value = bytes_to_hex(attr_bytes)
    end

    content_subtree:add(attr_bytes, string.format("%2.2d: %s = (%s)", i, nameAttribute, value))
end


-- Dissection function for Ethernet frame performance monitoring history data upstream and downstream(ME IDs 321 and 322)
local function dissect_ethernet_frame_performance_monitoring_history_data(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Interval end time"
        local interval_end_time = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, interval_end_time))
    elseif attribute_id == 2 then
        local nameAttribute = "Threshold data 1/2 ID"
        local threshold_data_id = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, threshold_data_id))
    elseif attribute_id == 3 then
        local nameAttribute = "Drop events"
        local drop_events = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, drop_events))
    elseif attribute_id == 4 then
        local nameAttribute = "Octets"
        local octets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, octets))
    elseif attribute_id == 5 then
        local nameAttribute = "Packets"
        local packets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, packets))
    elseif attribute_id == 6 then
        local nameAttribute = "Broadcast packets"
        local broadcast_packets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, broadcast_packets))
    elseif attribute_id == 7 then
        local nameAttribute = "Multicast packets"
        local multicast_packets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, multicast_packets))
    elseif attribute_id == 8 then
        local nameAttribute = "CRC errored packets"
        local crc_errored_packets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, crc_errored_packets))
    elseif attribute_id == 9 then
        local nameAttribute = "Undersize packets"
        local undersize_packets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, undersize_packets))
    elseif attribute_id == 10 then
        local nameAttribute = "Oversize packets"
        local oversize_packets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, oversize_packets))
    elseif attribute_id == 11 then
        local nameAttribute = "Packets 64 octets"
        local packets_64_octets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, packets_64_octets))
    elseif attribute_id == 12 then
        local nameAttribute = "Packets 65 to 127 octets"
        local packets_65_to_127_octets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, packets_65_to_127_octets))
    elseif attribute_id == 13 then
        local nameAttribute = "Packets 128 to 255 octets"
        local packets_128_to_255_octets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, packets_128_to_255_octets))
    elseif attribute_id == 14 then
        local nameAttribute = "Packets 256 to 511 octets"
        local packets_256_to_511_octets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, packets_256_to_511_octets))
    elseif attribute_id == 15 then
        local nameAttribute = "Packets 512 to 1023 octets"
        local packets_512_to_1023_octets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, packets_512_to_1023_octets))
    elseif attribute_id == 16 then
        local nameAttribute = "Packets 1024 to 1518 octets"
        local packets_1024_to_1518_octets = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, packets_1024_to_1518_octets))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Dissection function for Virtual Ethernet Interface Point (ME ID 329)
local function dissect_veip(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Administrative state"
        local admin_state = attr_bytes:uint()
        local desc = admin_state == 1 and "Locked" or "Unlocked"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, admin_state))
    elseif attribute_id == 2 then
        local nameAttribute = "Operational state"
        local operational_state = attr_bytes:uint()
        local desc = operational_state == 1 and "Disabled" or "Enabled"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, operational_state))
    elseif attribute_id == 3 then
        local nameAttribute = "Interdomain name"
        local interdomain_name = attr_bytes(0, 25):stringz()
        content_subtree:add(attr_bytes(0, 25), string.format("%2.2d: %s = %s", attribute_id, nameAttribute, interdomain_name))
    elseif attribute_id == 4 then
        local nameAttribute = "TCP/UDP pointer"
        local tcp_udp_pointer = attr_bytes:uint()
        local desc = tcp_udp_pointer == 0xFFFF and "Null pointer" or string.format("Pointer: 0x%04X", tcp_udp_pointer)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (%d)", attribute_id, nameAttribute, desc, tcp_udp_pointer))
    elseif attribute_id == 5 then
        local nameAttribute = "IANA assigned port"
        local iana_port = attr_bytes:uint()
        local desc = iana_port == 0xFFFF and "No assigned port" or string.format("Port: %d", iana_port)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s (0x%04X)", attribute_id, nameAttribute, desc, iana_port))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end



-- Dissection function for BBF TR-069 Management Server (ME ID 340)
local function dissect_bbf_tr069_management_server(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Administrative state"
        local admin_state = attr_bytes:uint()
        local state_desc = admin_state == 0 and "Unlocked (0)" or "Locked (1)"
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, state_desc))
    elseif attribute_id == 2 then
        local nameAttribute = "ACS network address"
        local acs_network_address = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, acs_network_address))
    elseif attribute_id == 3 then
        local nameAttribute = "Associated tag"
        local associated_tag = attr_bytes:uint()
        local tag_desc = associated_tag == 0xFFFF and "No VLAN or priority tag (0xFFFF)" or string.format("0x%04x", associated_tag)
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, tag_desc))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end
-- Dissection function for IPV6 Host Config Data (ME ID 347)
local function dissect_ipv6_host_config_data(This_content_subtree, This_attr_bytes, This_i)
    local i = This_i
    local attr_bytes = This_attr_bytes
    local content_subtree = This_content_subtree
    local attribute_offset = 0

    if i == 1 then  -- IP options
        local attr_list = { [0] = "DISABLE", [1] = "Enable IP stack" }
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. "IP options" .. " = " .. attr_list[attr_bytes:uint()] .. " (" .. attr_bytes .. ")")
        attribute_offset = attribute_offset + 1
    elseif i == 2 then  -- MAC address
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. "MAC address" .. " = " .. tostring(attr_bytes) .. " (" .. attr_bytes .. ")")
        attribute_offset = attribute_offset + 6
    elseif i == 3 then  -- Onu identifier
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. "Onu identifier" .. " = " .. tostring(attr_bytes) .. " (" .. attr_bytes .. ")")
        attribute_offset = attribute_offset + 25
    elseif i == 4 or i == 5 or i == 6 or i == 7 or i == 8 then  -- IPv6 link local address, IPv6 address, Default router, Primary DNS, Secondary DNS
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. "IPv6 address" .. " = " .. tostring(attr_bytes) .. " (" .. attr_bytes .. ")")
        attribute_offset = attribute_offset + 16
    elseif i == 9 then  -- Current address table
        local entry_length = 24
        while attribute_offset < attr_bytes:len() do
            local ip_addr = attr_bytes(attribute_offset, 16):bytes()
            local preferred_lifetime = attr_bytes(attribute_offset + 16, 4):uint()
            local valid_lifetime = attr_bytes(attribute_offset + 20, 4):uint()
            content_subtree:add(attr_bytes(attribute_offset, entry_length), string.format("%2.2d", i) .. ": Current address table = IP: " .. tostring(ip_addr) .. ", Preferred lifetime: " .. preferred_lifetime .. "s, Valid lifetime: " .. valid_lifetime .. "s")
            attribute_offset = attribute_offset + entry_length
        end
    elseif i == 10 then  -- Current default router table
        local entry_length = 16
        while attribute_offset < attr_bytes:len() do
            local router_ip = attr_bytes(attribute_offset, 16):bytes()
            content_subtree:add(attr_bytes(attribute_offset, entry_length), string.format("%2.2d", i) .. ": Current default router table = " .. tostring(router_ip))
            attribute_offset = attribute_offset + entry_length
        end
    elseif i == 11 then  -- Current DNS table
        local entry_length = 16
        while attribute_offset < attr_bytes:len() do
            local dns_ip = attr_bytes(attribute_offset, 16):bytes()
            content_subtree:add(attr_bytes(attribute_offset, entry_length), string.format("%2.2d", i) .. ": Current DNS table = " .. tostring(dns_ip))
            attribute_offset = attribute_offset + entry_length
        end
    elseif i == 12 then  -- Dynamic host configuration protocol unique identifier (DUID)
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. "DUID" .. " = " .. tostring(attr_bytes) .. " (" .. attr_bytes .. ")")
        attribute_offset = attribute_offset + 25
    elseif i == 13 then  -- On-link prefix
        local prefix_length = attr_bytes(0, 1):uint()
        local autonomous_flag = attr_bytes(1, 1):uint()
        local prefix = attr_bytes(2, 16):bytes()
        local preferred_lifetime = attr_bytes(18, 4):uint()
        local valid_lifetime = attr_bytes(22, 4):uint()
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": On-link prefix = Prefix length: " .. prefix_length .. ", Autonomous flag: " .. autonomous_flag .. ", Prefix: " .. tostring(prefix) .. ", Preferred lifetime: " .. preferred_lifetime .. "s, Valid lifetime: " .. valid_lifetime .. "s")
        attribute_offset = attribute_offset + 26
    elseif i == 14 then  -- Current on-link prefix table
        local entry_length = 26
        while attribute_offset < attr_bytes:len() do
            local prefix_length = attr_bytes(attribute_offset, 1):uint()
            local autonomous_flag = attr_bytes(attribute_offset + 1, 1):uint()
            local prefix = attr_bytes(attribute_offset + 2, 16):bytes()
            local preferred_lifetime = attr_bytes(attribute_offset + 18, 4):uint()
            local valid_lifetime = attr_bytes(attribute_offset + 22, 4):uint()
            content_subtree:add(attr_bytes(attribute_offset, entry_length), string.format("%2.2d", i) .. ": Current on-link prefix table = Prefix length: " .. prefix_length .. ", Autonomous flag: " .. autonomous_flag .. ", Prefix: " .. tostring(prefix) .. ", Preferred lifetime: " .. preferred_lifetime .. "s, Valid lifetime: " .. valid_lifetime .. "s")
            attribute_offset = attribute_offset + entry_length
        end
    elseif i == 15 then  -- Relay agent options
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": Relay agent options = " .. tostring(attr_bytes) .. " (" .. attr_bytes .. ")")
        attribute_offset = attribute_offset + 2
    else
        content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": Unknown attribute")
    end
end

-- Dissection function for Enhanced FEC Performance Monitoring History Data (ME ID 453)
local function dissect_enhanced_fec_pm_history_data(content_subtree, attr_bytes, attribute_id)
    if attribute_id == 1 then
        local nameAttribute = "Interval end time"
        local interval_end_time = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, interval_end_time))
    elseif attribute_id == 2 then
        local nameAttribute = "Threshold data 64 bit ID"
        local threshold_data_id = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, threshold_data_id))
    elseif attribute_id == 3 then
        local nameAttribute = "Corrected bytes"
        local corrected_bytes = attr_bytes:uint64():tonumber()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, tostring(corrected_bytes)))
    elseif attribute_id == 4 then
        local nameAttribute = "Corrected code words"
        local corrected_code_words = attr_bytes:uint64():tonumber()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, tostring(corrected_code_words)))
    elseif attribute_id == 5 then
        local nameAttribute = "Uncorrectable code words"
        local uncorrectable_code_words = attr_bytes:uint64():tonumber()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, tostring(uncorrectable_code_words)))
    elseif attribute_id == 6 then
        local nameAttribute = "Total code words"
        local total_code_words = attr_bytes:uint64():tonumber()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %s", attribute_id, nameAttribute, tostring(total_code_words)))
    elseif attribute_id == 7 then
        local nameAttribute = "FEC errored seconds"
        local fec_errored_seconds = attr_bytes:uint()
        content_subtree:add(attr_bytes, string.format("%2.2d: %s = %d", attribute_id, nameAttribute, fec_errored_seconds))
    else
        content_subtree:add(attr_bytes, string.format("%2.2d: Unknown attribute", attribute_id))
    end
end

-- Maps an ME class number to the function that knows how to decode its
-- attributes in detail. MEs not listed here fall back to the generic
-- "name (hex bytes)" rendering below.
local me_attribute_dissectors = {
	[5]   = dissect_cardholder,
	[6]   = dissect_circuit_pack,
	[7]   = dissect_software_image,
	[11]  = dissect_pptp_ethernet_uni,
	[45]  = dissect_mac_bridge_service_profile,
	[47]  = dissect_mac_bridge_port_config_data,
	[53]  = dissect_pots_uni,
	[84]  = dissect_vlan_tagging_filter_data,
	[130] = dissect_ieee_802_1p_mapper_service_profile,
	[131] = dissect_olt_g,
	[134] = dissect_ip_host_config_data,
	[135] = dissect_ip_host_performance_monitoring_history_data,
	[138] = dissect_voip_config_data,
	[141] = dissect_voip_line_status,
	[148] = dissect_authentication_security_method,
	[171] = dissect_extended_vlan_tagging_operation_configuration_data,
	[256] = dissect_onu_g,
	[257] = dissect_onu2_g,
	[262] = dissect_t_cont,
	[263] = dissect_ani_g,
	[264] = dissect_uni_g,
	[266] = dissect_gem_interworking_tp,
	[268] = dissect_gem_port_network_ctp,
	[272] = dissect_gal_ethernet_profile,
	[277] = dissect_priority_queue_g,
	[278] = dissect_traffic_scheduler,
	[281] = dissect_multicast_gem_iw_tp,
	[309] = dissect_multicast_operations_profile,
	[310] = dissect_multicast_subscriber_config_info,
	[312] = dissect_fec_pm_history_data,
	[321] = dissect_ethernet_frame_performance_monitoring_history_data,
	[322] = dissect_ethernet_frame_performance_monitoring_history_data,
	[329] = dissect_veip,
	[332] = dissect_enhanced_security_control,
	[340] = dissect_bbf_tr069_management_server,
	[347] = dissect_ipv6_host_config_data,
	[453] = dissect_enhanced_fec_pm_history_data,
}

function omciproto.dissector (buffer, pinfo, tree)
	if buffer:len() == 0 then return end -- validate packet length is adequate, otherwise quit

	-- Show name of the protocol, create Tree item for displaying info
	pinfo.cols.protocol = omciproto.name
	local subtree = tree:add(omciproto, buffer())

	-- Start analysing data
	local offset = 0

	-- OMCI Transaction Correlation Identifier
	local tci = buffer(offset, 2)
	subtree:add(f.tci, tci)
	offset = offset +  2

	-- OMCI Message Type
	local msg_type = buffer(offset, 1)
	local msg_type_mt = msgtype[msg_type:bitfield(3,5)]
	local msg_type_ar = msg_type:bitfield(1,1)
	local msg_type_ak = msg_type:bitfield(2,1)
	local msgtype_subtree = subtree:add(msg_type, "Message Type = " .. msg_type_mt)
	msgtype_subtree:add(f.msg_type_db, msg_type)
	msgtype_subtree:add(f.msg_type_ar, msg_type)
	msgtype_subtree:add(f.msg_type_ak, msg_type)
	msgtype_subtree:add(f.msg_type_mt, msg_type)
	offset = offset +  1

	-- OMCI Device ID
	local dev_id = buffer(offset, 1)
	subtree:add(f.dev_id, dev_id)
	offset = offset +  1

	-- OMCI Message Entity Class & Instance
	local me_class = buffer(offset, 2)
	local me_instance = buffer(offset + 2, 2)
	local me_class_name = omci_def[me_class:uint()].me_class_name

	local devid_subtree = subtree:add(buffer(offset, 4), "Message Identifier, ME Class = " .. me_class_name .. ", Instance = " .. me_instance:uint())
--	devid_subtree:add(f.me_class, me_class)
	devid_subtree:add(f.me_class_str, me_class_name .. " (" .. me_class .. ")")
	devid_subtree:add(f.me_id, me_instance)
	offset = offset +  4

	-- OMCI Attributes and/or message result
	local content = buffer(offset, math.min(32, buffer:len() - offset))
	if( (msg_type_mt == "Get" or msg_type_mt == "Get Current Data" or msg_type_mt == "Get Next") and msg_type_ar == 1 and msg_type_ak == 0) then
		local attribute_mask = content(0, 2)
		local attributemask_subtree = subtree:add(attribute_mask, "Attribute Mask (0x" .. attribute_mask .. ")" )
		attributemask_subtree:add(attribute_mask, toBinStr(tostring(attribute_mask)))
		local content_subtree = subtree:add(content, "Attribute List")
		attributes = omci_def[me_class:uint()]
		for i = 1,#attributes do
			local attr = attributes[i]
			if attribute_mask:bitfield(i-1,1) == 1 then
				content_subtree:add(string.format("%2.2d", i) .. ": " .. attr.attname)
			end
		end
	end

	if( (msg_type_mt == "Get" or msg_type_mt == "Get Current Data" or msg_type_mt == "Get Next") and msg_type_ar == 0 and msg_type_ak == 1) then
		subtree:add(content(0,1), "Result: " .. msg_result[content(0,1):uint()] .. " (" .. content(0,1) .. ")")
		local attribute_mask = content(1, 2)
		local attributemask_subtree = subtree:add(attribute_mask, "Attribute Mask (0x" .. attribute_mask .. ")" )
		attributemask_subtree:add(attribute_mask, toBinStr(tostring(attribute_mask)))
		local content_subtree = subtree:add(content, "Attribute List")
		local attributes = {}
		local attribute_offset = 0
		attributes = omci_def[me_class:uint()]
		attribute_offset=3
		local dissect_fn = me_attribute_dissectors[me_class:uint()]
		for i = 1,#attributes do
			local attr = attributes[i]
			if attribute_mask:bitfield(i-1,1) == 1 then
				local attr_bytes = content(attribute_offset, attr.length)
				if dissect_fn then
					dissect_fn(content_subtree, attr_bytes, i, me_instance)
				else
					content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. attr.attname .. " (" .. attr_bytes .. ")")
				end
				attribute_offset = attribute_offset + attr.length
			end
		end
	end

	if( msg_type_mt == "Set" and msg_type_ar == 1 and msg_type_ak == 0) then
		local attribute_mask = content(0, 2)
		local attributemask_subtree = subtree:add(attribute_mask, "Attribute Mask (0x" .. attribute_mask .. ")" )
		attributemask_subtree:add(attribute_mask, toBinStr(tostring(attribute_mask)))
		local content_subtree = subtree:add(content, "Attribute List")
		local attributes = {}
		local attribute_offset = 0
		attributes = omci_def[me_class:uint()]
		attribute_offset=2
		local dissect_fn = me_attribute_dissectors[me_class:uint()]
		for i = 1,#attributes do
			local attr = attributes[i]
			if attribute_mask:bitfield(i-1,1) == 1 then
				local attr_bytes = content(attribute_offset, attr.length)
				if dissect_fn then
					dissect_fn(content_subtree, attr_bytes, i, me_instance)
				else
					content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. attr.attname .. " (" .. attr_bytes .. ")")
				end
				attribute_offset = attribute_offset + attr.length
			end
		end
	end

	if((msg_type_mt == "Set" or
		msg_type_mt == "Create" or
		msg_type_mt == "MIB Reset" or
		msg_type_mt == "Test" ) and msg_type_ar == 0 and msg_type_ak == 1) then
		subtree:add(content(0,1), "Result: " .. msg_result[content(0,1):uint()] .. " (" .. content(0,1) .. ")")
	end

	if( msg_type_mt == "Create" and msg_type_ar == 1 and msg_type_ak == 0) then
		local content_subtree = subtree:add(content, "Attribute List")
		local attributes = {}
		local attribute_offset = 0
		attributes = omci_def[me_class:uint()]
		attribute_offset=0
		local dissect_fn = me_attribute_dissectors[me_class:uint()]
		for i = 1,#attributes do
			local attr = attributes[i]
			if attr.setbycreate then
				local attr_bytes = content(attribute_offset, attr.length)
				if dissect_fn then
					dissect_fn(content_subtree, attr_bytes, i, me_instance)
				else
					content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. attr.attname .. " (" .. attr_bytes .. ")")
				end
				attribute_offset = attribute_offset + attr.length
			end
		end
	end

	if(msg_type_mt == "MIB Upload" and msg_type_ar == 0 and msg_type_ak == 1) then
		subtree:add(content(0,2), "Number of subsequent commands: " .. content(0,2):uint() .. " (" .. content(0,2) .. ")")
	end

	if(msg_type_mt == "MIB Upload Next" and msg_type_ar == 1 and msg_type_ak == 0) then
		subtree:add(content(0,2), "Command number: " .. content(0,2):uint() .. " (" .. content(0,2) .. ")")
	end

	if(msg_type_mt == "MIB Upload Next" and msg_type_ar == 0 and msg_type_ak == 1) then
		local upload_substree = subtree:add(content, "ME Class Upload Content")
		local upload_me_class = content(0,2)
		local upload_me_instance = content(2,2)
		upload_substree:add( upload_me_class, "Managed Entity Class: " .. omci_def[upload_me_class:uint()].me_class_name .. " (" .. upload_me_class:uint() .. ")")
		upload_substree:add(upload_me_instance, "Managed Entity Instance: " .. upload_me_instance:uint() .. " (0x" .. upload_me_instance .. ")")
		local attribute_mask = content(4, 2)
		local attributemask_subtree = upload_substree:add(attribute_mask, "Attribute Mask (0x" .. attribute_mask .. ")" )
		attributemask_subtree:add(attribute_mask, toBinStr(tostring(attribute_mask)))
		local content_subtree = upload_substree:add(content, "Attribute List")
		local attributes = {}
		local attribute_offset
		attributes = omci_def[upload_me_class:uint()]
		attribute_offset=6
		local dissect_fn = me_attribute_dissectors[upload_me_class:uint()]
		for i = 1,#attributes do
			local attr = attributes[i]
			if attribute_mask:bitfield(i-1,1) == 1 then
				local attr_bytes = content(attribute_offset, attr.length)
				if dissect_fn then
					dissect_fn(content_subtree, attr_bytes, i, upload_me_instance)
				else
					content_subtree:add(attr_bytes, string.format("%2.2d", i) .. ": " .. attr.attname .. " (" .. attr_bytes .. ")")
				end
				attribute_offset = attribute_offset + attr.length
			end
		end
		me_class_name = me_class_name .. " (" .. omci_def[upload_me_class:uint()].me_class_name .. ")"
	end

	if(msg_type_mt == "Test" and msg_type_ar == 1 and msg_type_ak == 0) then
		if( dev_id:uint() == 0x0b) then -- ITU-T G988 XGPON
			if( me_class:uint() == 263 ) then -- ANI-G
				subtree:add(content(0,2), "Size of message content field: " .. content(0,2))
				subtree:add(content(2,1), "Test to perform: " .. test_message_name[content(2,1):uint()] .. " (" .. content(2,1) .. ")")
			end
		elseif( dev_id:uint() == 0x0a) then -- ITU-T G984.4 GPON
			if( me_class:uint() == 263 ) then -- ANI-G
				subtree:add(content(0,1), "Test to perform: " .. test_message_name[content(0,1):uint()] .. " (" .. content(0,1) .. ")")
			end
		end
	end

	if(msg_type_mt == "Test Result" and msg_type_ar == 0 and msg_type_ak == 0 ) then
		local content_subtree = subtree:add(content, "Test report")
		if( me_class_name == "ANI-G" ) then
			if( content(0,1):uint() == 1 ) then
				content_subtree:add(content(0,3), "Test " .. string.format("%2.2d: ", content(0,1):uint()) .. "Power feed voltage = " .. content(1,2):int() * 20 .. " mV (0x" .. content(1,2) .. ")")
			else
				content_subtree:add_expert_info( PI_MALFORMED, PI_ERROR, "Unexpected 0x" .. content(0,1) .. " test at this location " )
			end
			if( content(3,1):uint() == 3 ) then
				if( content(4,2):int() ~= 0 ) then
					content_subtree:add(content(3,3), "Test " .. string.format("%2.2d: ", content(3,1):uint()) .. "Received optical power = " .. content(4,2):int() * 0.002 - 30 .. " dBm (0x" .. content(4,2) .. ")")
				else
					content_subtree:add(content(3,3), "Test " .. string.format("%2.2d: ", content(3,1):uint()) .. "Received optical power: Not supported")
				end
			else
				content_subtree:add_expert_info( PI_MALFORMED, PI_ERROR, "Unexpected 0x" .. content(3,1) .. " test at this location " )
			end
			if( content(6,1):uint() == 5 ) then
				if( content(7,2):int() ~= 0 ) then
					content_subtree:add(content(6,3), "Test " .. string.format("%2.2d: ", content(6,1):uint()) .. "Transmitted optical power = " .. content(7,2):int() * 0.002 - 30 .. " dBm (0x" .. content(7,2) .. ")")
				else
					content_subtree:add(content(6,3), "Test " .. string.format("%2.2d: ", content(6,1):uint()) .. "Transmitted optical power: Not supported" )
				end
			else
				content_subtree:add_expert_info( PI_MALFORMED, PI_ERROR, "Unexpected 0x" .. content(6,1) .. " test at this location " )
			end
			if( content(9,1):uint() == 9 ) then
				content_subtree:add(content(9,3), "Test " .. string.format("%2.2d: ", content(9,1):uint()) .. "Laser bias current = " .. content(10,2):int() * 2 .. " uA (0x" .. content(10,2) .. ")")
			else
				content_subtree:add_expert_info( PI_MALFORMED, PI_ERROR, "Unexpected 0x" .. content(9,1) .. " test at this location " )
			end
			if( content(12,1):uint() == 12 ) then
				content_subtree:add(content(12,3), "Test " .. string.format("%2.2d: ", content(12,1):uint()) .. "Temperature = " .. content(13,2):int() / 256.0 .. " deg C (0x" .. content(13,2) .. ")")
			else
				content_subtree:add_expert_info( PI_MALFORMED, PI_ERROR, "Unexpected 0x" .. content(13,1) .. " test at this location " )
			end
		else
			subtree:add(content, "Test Result for ME Class " .. me_class_name .. " is not implemented!")
		end
	end

	if(msg_type_mt == "Alarm" and msg_type_ar == 0 and msg_type_ak == 0 ) then
		local alarm_subtree = subtree:add(content(0,27), "Alarms")
		local alarm_set = false
		for i = 0, 27 do --loop through all alarms
			for j = 0, 7 do
				if(content(i,1):bitfield(j,1) == 1) then
					alarm_subtree:add(content(i,1), "Alarm number " .. i*8+j .. " is set")
					alarm_set = true
				end
			end
		end
		if( alarm_set == false) then
			alarm_subtree:add("All alarms cleared")
		end
		alarm_subtree:add(content(28,3), "Padding")
		alarm_subtree:add(content(31,1), "Sequence number: 0x" .. content(31,1) )
	end

	if (msg_type_mt == "Start Software Download" and msg_type_ar == 1 and msg_type_ak == 0) then
		subtree:add("Attributes")
		local attribute_offset = 0
		local attr_bytes = content:range(attribute_offset, 1)
		local window_size = attr_bytes:uint()
		local nameAttribute = "Window Size"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %d", 1, nameAttribute, window_size + 1))
		attribute_offset = attribute_offset + 1
		attr_bytes = content:range(attribute_offset, 4)
		local image_size = attr_bytes:uint()
		local image_size_mb = image_size / 1048576
		nameAttribute = "Image Size"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %d bytes (%.2f MB)", 2, nameAttribute, image_size, image_size_mb))
		attribute_offset = attribute_offset + 4
		attr_bytes = content:range(attribute_offset, 1)
		local number_of_circuit_packs = attr_bytes:uint()
		nameAttribute = "Number of circuit packs to be updated in parallel"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %d", 3, nameAttribute, number_of_circuit_packs))
		attribute_offset = attribute_offset + 1
		attr_bytes = content:range(attribute_offset, 1)
		local ms_byte = attr_bytes:uint()
		nameAttribute = "MS byte of software image instance (slot number of circuit pack)"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %d", 4, nameAttribute, ms_byte))
		attribute_offset = attribute_offset + 1
		attr_bytes = content:range(attribute_offset, 1)
		local ls_byte = attr_bytes:uint()
		nameAttribute = "LS byte of software image instance (value 0..1 or 2..254 vendor-specific)"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %d", 5, nameAttribute, ls_byte))
	end
	if (msg_type_mt == "Start Software Download" and msg_type_ar == 0 and msg_type_ak == 1) then
		subtree:add("Attributes")
		local attribute_offset = 0
		local attr_bytes = content:range(attribute_offset, 1)
		local result = attr_bytes:uint()
		local nameAttribute = "Result"
		local reason_desc = {
			[0] = "command processed successfully",
			[1] = "command processing error",
			[2] = "command not supported",
			[3] = "parameter error",
			[4] = "unknown managed entity",
			[5] = "unknown managed entity instance",
			[6] = "device busy"
		}
		local reason = reason_desc[result] or "Unknown"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %s", 1, nameAttribute, reason))
		attribute_offset = attribute_offset + 1
		attr_bytes = content:range(attribute_offset, 1)
		local window_size = attr_bytes:uint()
		nameAttribute = "Window Size"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %d", 2, nameAttribute, window_size + 1))
		attribute_offset = attribute_offset + 1
	end

	if (msg_type_mt == "Download Section" and msg_type_ak == 0) then
		subtree:add("Attributes")
		local attribute_offset = 0
		local attr_bytes = content:range(attribute_offset, 1)
		local message_number = attr_bytes:uint()
		local nameAttribute = "Message Number"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %d", 1, nameAttribute, message_number + 1))
	end
	if (msg_type_mt == "Download Section" and msg_type_ak == 1) then
		subtree:add("Attributes")
		local attribute_offset = 0
		local attr_bytes = content:range(attribute_offset, 1)
		local result = attr_bytes:uint()
		local nameAttribute = "Result"
		local reason_desc = {
			[0] = "command processed successfully",
			[1] = "command processing error",
			[2] = "command not supported",
			[3] = "parameter error",
			[4] = "unknown managed entity",
			[5] = "unknown managed entity instance",
			[6] = "device busy"
		}
		local reason = reason_desc[result] or "Unknown"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %s", 1, nameAttribute, reason))
		attribute_offset = attribute_offset + 1
		attr_bytes = content:range(attribute_offset, 1)
		local total_messages = attr_bytes:uint()
		local nameAttribute2 = "Total Messages Received"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %d", 2, nameAttribute2, total_messages + 1))
	end

	if (msg_type_mt == "End Software Download" and msg_type_ar == 1) then
		subtree:add("Attributes")
		local attribute_offset = 0
		local attr_bytes = content:range(attribute_offset, 4)
		local crc = attr_bytes:uint()
		local nameAttribute = "CRC-32"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %d", 1, nameAttribute, crc))
		attribute_offset = attribute_offset + 4
		attr_bytes = content:range(attribute_offset, 4)
		local image_size = attr_bytes:uint()
		local image_size_mb = image_size / 1048576
		nameAttribute = "Image Size"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %d bytes (%.2f MB)", 2, nameAttribute, image_size, image_size_mb))
		attribute_offset = attribute_offset + 4
	end

	if (msg_type_mt == "End Software Download" and msg_type_ak == 1) then
		subtree:add("Attributes")
		local attribute_offset = 0
		local attr_bytes = content:range(attribute_offset, 1)
		local result = attr_bytes:uint()
		local nameAttribute = "Result"
		local reason_desc = {
			[0] = "command processed successfully",
			[1] = "command processing error",
			[2] = "command not supported",
			[3] = "parameter error",
			[4] = "unknown managed entity",
			[5] = "unknown managed entity instance",
			[6] = "device busy"
		}
		local reason = reason_desc[result] or "Unknown"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %s", 1, nameAttribute, reason))
		attribute_offset = attribute_offset + 1
	end

	if (msg_type_mt == "Activate Software" and msg_type_ar == 1) then
		subtree:add("Attributes")
		local attribute_offset = 0
		local attr_bytes = content:range(attribute_offset, 1)
		local result = attr_bytes:uint()
		local nameAttribute = "Action"
		local action_desc = {
			[0] = "Activate image unconditionally",
			[1] = "Activate image only if no POTS/VoIP calls are in progress",
			[2] = "Activate image only if no emergency call is in progress",
			[3] = "Reserved",
		}
		local action = action_desc[result] or "Unknown"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %s", 1, nameAttribute, action))
	end
	if ((msg_type_mt == "Activate Software" or msg_type_mt == "Commit Software") and msg_type_ak == 1) then
		subtree:add("Attributes")
		local attribute_offset = 0
		local attr_bytes = content:range(attribute_offset, 1)
		local result = attr_bytes:uint()
		local nameAttribute = "Result"
		local reason_desc = {
			[0] = "command processed successfully",
			[1] = "command processing error",
			[2] = "command not supported",
			[3] = "parameter error",
			[4] = "unknown managed entity",
			[5] = "unknown managed entity instance",
			[6] = "device busy"
		}
		local reason = reason_desc[result] or "Unknown"
		subtree:add(attr_bytes, string.format("%2.2d: %s = %s", 1, nameAttribute, reason))
	end

	offset = offset + 32

	-- OMCI Trailer (if any)
	if( buffer:len() > 46) then
		local trailer = buffer(offset, 8)
		local trailer_subtree = subtree:add(trailer, "Trailer")
		trailer_subtree:add(f.cpcsuu_cpi, trailer(0,2))
		trailer_subtree:add(f.cpcssdu_length, trailer(2,2))
		trailer_subtree:add(f.crc32, trailer(4,4))
	end

	if( msg_type_ar == 0 ) then
		msg_type_mt = "ONU< " .. msg_type_mt
	else
		msg_type_mt = "OLT> " .. msg_type_mt
	end

	while msg_type_mt:len() < 25 do  -- Padding to align ME classes
		msg_type_mt = msg_type_mt .. " "
	end
    pinfo.cols.info:set(msg_type_mt .. " - " .. me_class_name)
	subtree:append_text (", " .. msg_type_mt .. " - " .. me_class_name )	-- at the top of the OMCI tree
end

-- Register the dissector
local ether_table = DissectorTable.get( "ethertype" )
ether_table:add(0x88B5, omciproto)
