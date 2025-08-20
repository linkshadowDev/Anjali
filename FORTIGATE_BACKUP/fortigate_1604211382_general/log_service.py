import sys,os
import time
import subprocess
import select
import re
# import logging
import json
#path to the common python files
sys.path.append('/opt/linkprocess')
import time
# from elasticsearch import helpers
from datetime import datetime
from collections import defaultdict
import common_v3 as common
from common_functions_v3 import get_mac_from_redis
from common_functions_v3 import validate_ip

from module_v3.others.datetime_z import parse_datetime
import traceback
#Redis
from module_v3.lib.services import Services as LSServices
redisClientSyslog = LSServices.get_redis_client()
pipe_redis = redisClientSyslog.pipeline(transaction=False)
# ad_log_source = redisClientSyslog.hget('settingsGeneral', 'activeDirectoryLogSource')
# print('iii',redisClientSyslog.smembers('deviceNames'))
r = LSServices.get_redis_client()
pipe = r.pipeline(transaction=False)
ad_log_source = r.hget('settingsGeneral', 'activeDirectoryLogSource')

# es = Elasticsearch()
# from main import external_fortigate_parser
#anomaly imports
# import createESIndices

# import parq_device_logs as sqlite_device_logs #not found parq_device_logs
# import sqlite_device_logs as sqlite_device_logs
# import AD_anomaly_detection_v3 as anomaly_check

#path to lib_date_finder and vpn_log_parser
sys.path.append('/opt/linkprocess/realtime_V3/syslog_engine/')
import lib_date_finder
import vpn_log_parser

#creating object for DateFinder and vpnLogParser
obj_datefinder = lib_date_finder.DateFinder()
obj_vpnlogparsing = vpn_log_parser.vpnLogParser()
obj_vpnlogparsing.cachedSettings()

# Sets to hold users and user-computer pairs already seen in the time interval set above in anomaly_retention_period
time_of_login_users_already_seen    = set()
user_machine_anomaly_pairs_seen     = set()
ad_anomalies_to_save_to_es          = []
users_and_total_number_of_successful_logins = defaultdict(int)


# device_to_ip_dict = {}
# for device in r.smembers('deviceNames'):
#     device_to_ip_dict[device] = r.hget('settingsDevice:'+device, 'ip')
# ip_to_device_dict = dict((v,k) for k,v in device_to_ip_dict.items())
# print('=======================',ip_to_device_dict)

# MAIN_SETTINGS = dict()
# MAIN_SETTINGS['device_ip_list'] = list()
# MAIN_SETTINGS['device_dict'] = dict()
# MAIN_SETTINGS['device_type_dict'] = dict()

debug_variable =False

def concat_to_string(*kwargs):
    final_string = ''
    for i in kwargs:
        final_string = (final_string+' '+str(i).strip()).strip()
    return final_string


#To keep track of time
start_time                              = time.time()
cron_start_time                         = time.time()
duplicate_elimination_time              = time.time()
seconds_to_wait                         = 60
outer_infinite_loop_sleep_time          = 300
#inner_infinite_loop_sleep_time          = 3600
inner_infinite_loop_sleep_time          =   time.time() + 30
anomaly_retention_period                = 60#3600
user_service_accounts_login_difference  = 20

#Setting up logger
# logger = logging.getLogger()
# logger.setLevel(logging.INFO)

#Other info
logrhythm_ip = r.hget('settingsSiem','ip')
#variable defining for rejex patterns
re_dst_ip_custom  = re.compile(r'dst=(\d*.\d*.\d*.\d*)')
re_src_ip_custom  = re.compile(r'src=(\d*.\d*.\d*.\d*)')
re_src_port_custom  = re.compile(r'spt=(\d*)')
re_dst_port_custom  = re.compile(r'dpt=(\d*)')

re_ip = re.compile("\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
re_port = re.compile("\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/(\d+)")



"""These lists will be used to temporarily hold information before a threshold is crossed,
Once the threshold is crossed, the contents of the lists will be written to Elasticsearch
and Redis, after which the list will be emptied and the process will repeat again.
"""
elastic_search_device_documents     = []
log_source_ip_lst                   = []     
device_based_sql_event_list_logrhythm = dict()


# MAIN_SETTINGS['deviceNames'] = redisClientSyslog.smembers('deviceNames')
# # MAIN_SETTINGS['globalParserByDevice'] = redisClientSyslog.hgetall("globalParserByDevice")
# for device in  MAIN_SETTINGS['deviceNames']:
#     device_settings = redisClientSyslog.hgetall('settingsDevice:' + str(device))
#     if device_settings is not None:
#         if device_settings['ip'] not in  MAIN_SETTINGS['device_ip_list']:
#             MAIN_SETTINGS['device_ip_list'].append(device_settings['ip'])
#             MAIN_SETTINGS['device_type_dict'][device_settings['ip']] = device_settings['deviceType']
#         MAIN_SETTINGS['device_dict'][device_settings['ip']]=device_settings
# print(MAIN_SETTINGS['device_dict'].keys(),'&&&&&&&&&&&&&&')
def extract_from_raw_msg(raw_message):           
    #raw_message = msgFromQue['raw_message']
    sip, dip, ip1, ip2, ip3, ip4, direction, sType, dType ="", "", "", "", "", "" ,"", "", ""
    sport, dport, port1, port2, port3, port4 = "", "", "", "", "", ""
    
    ipList = re.findall(re_ip,raw_message)
    portList = re.findall(re_port,raw_message)
    print("11",ipList,'22',portList,'33')
    
    row={}
    row['sip'] = sip
    row['dip'] = dip
    row['sport'] = sport
    row['dport'] = dport
    print(row,'----row---')
    if len(ipList) < 2: #BREAK if no sufficient detected ip's
        return row  

    detectedIpList_unsure = ipList
    detectedIpList = []
    deviceType = ""
    detectedPortList = portList

    for each_ip in detectedIpList_unsure:
        if not (any(int(each_ip_split)>255 for each_ip_split in each_ip.split('.')) or each_ip.endswith('.0.0') or each_ip.endswith('.255.255')):
            detectedIpList.append(each_ip)
            # continue

    detectedIpList= list(set(detectedIpList))   
    if '0.0.0.0' in detectedIpList: detectedIpList.remove('0.0.0.0')
    
    if len(detectedIpList)>0:
        ip1 = str(detectedIpList[0])
    if len(detectedIpList)>1:
        ip2 = str(detectedIpList[1])
    if len(detectedIpList)>2:
        ip3 = str(detectedIpList[2])
    if len(detectedIpList)>3:
        ip4 = str(detectedIpList[3])
    if len(detectedPortList)>0:
        port1 = str(detectedPortList[0])
    if len(detectedPortList)>1:
        port2 = str(detectedPortList[1])
    if len(detectedPortList)>2:
        port3 = str(detectedPortList[2])
    if len(detectedPortList)>3:
        port4 = str(detectedPortList[3])
    
    if len(ip1) > 1 and len(ip2) == 0: 
        sip = ip1
    #has 2 ip
    elif len(ip1) > 1 and len(ip2) > 1 and len(ip3) < 1: 
        sip = ip1 #default
        dip = ip2 #default
        if len(port1) > 1:
            
            if int(port1)>10000:
                sip = ip1
                dip = ip2
                sport = port1
                dport = port2
            else:
                sip = ip2
                dip = ip1
                sport = port2
                dport = port1
        else:
            if IP(str(ip1)).iptype() == "PRIVATE":
                sip = ip1
                dip = ip2
            else:
                sip = ip2
                dip = ip1
    #has 3 ip
    elif len(ip1) > 1 and len(ip2) > 1 and len(ip3) > 1 and len(ip4) < 1:
        sip = ip1 #default
        dip = ip3 #default
        
        if len(port1) > 1 and len(port2) > 1:
            if int(port1)>10000:
                sip = ip1
                dip = ip3
                sport = port1
                dport = port3
            elif int(port1)<10000:
                sip = ip3
                dip = ip2
                sport = port2
                dport = port1
        else:
            if IP(str(ip1)).iptype() == "PRIVATE":
                sip = ip1
                dip = ip3
            else:
                sip = ip3
                dip = ip1
    #has 4 ip
    elif len(ip1) > 1 and len(ip2) > 1 and len(ip2) > 1 and len(ip4) > 1:
        sip = ip1 #default
        dip = ip4 #default
        if len(port1) > 1:
            if int(port1)>10000:
                sip = ip1
                dip = ip4
                sport = port1
                if len(port4)>1:
                    dport = port4
                elif len(port3)>1:
                    dport = port3
                elif len(port2)>1:
                    dport = port2
            elif int(port1)<10000:
                sip = ip4
                dip = ip1
                dport = port1
                if len(port4)>1:
                    sport = port4
                elif len(port3)>1:
                    sport = port3
                elif len(port2)>1:
                    sport = port2
        else:
            if IP(str(ip1)).iptype() == "PRIVATE":
                sip = ip1
                dip = ip4
            else:
                sip = ip4
                dip = ip1
    row={}
    row['sip'] = sip
    row['dip'] = dip
    row['sport'] = sport
    row['dport'] = dport
    return row
        
def process_device_log(raw_fortigate_log,syslog_hostname):

    global device_type_dict
    global device_host_names
    global log_source_ip_lst 
    global debug_variable

    eventid_msgmap = {"1000":   "Audit",
    "1020": "Audit/Authentication Success",
    "1040": "Audit/Authentication Failure",
    "1060": "Audit/Access Success",
    "1080": "Audit/Access Failure",
    "1100": "Audit/Account Created",
    "1120": "Audit/Account Deleted",
    "1140": "Audit/Other Audit Success",
    "1160": "Audit/Account Modified",
    "1200": "Audit/Access Granted",
    "1220": "Audit/Access Revoked",
    "1400": "Audit/Startup and Shutdown",
    "1500": "Audit/Policy",
    "1600": "Audit/Configuration",
    "1998": "Audit/Other Audit Failure",
    "1999": "Audit/Other",
    "2000": "Security",
    "2100": "Security/Reconnaissance",
    "2200": "Security/Suspicious",
    "2250": "Security/Misuse",
    "2300": "Security/Attack",
    "2400": "Security/Malware",
    "2500": "Security/Denial of Service",
    "2600": "Security/Compromise",
    "2700": "Security/Vulnerability",
    "2810": "Security/Failed Attack",
    "2820": "Security/Failed Denial of Service",
    "2830": "Security/Failed Malware",
    "2840": "Security/Failed Suspicious",
    "2850": "Security/Failed Misuse",
    "2860": "Security/Failed Activity",
    "2900": "Security/Activity",
    "2999": "Security/Other",
    "3000": "Operations",
    "3100": "Ops/Critical",
    "3200": "Ops/Error",
    "3300": "Ops/Warning",
    "3400": "Ops/Information",
    "3500": "Ops/Network Allow",
    "3510": "Ops/Network Deny",
    "3520": "Ops/Network Traffic",
    "3999":"Ops/Other" }
    print(raw_fortigate_log)
#     #TODO: This is temporary - the anomaly ID needs to be fetched from the common.py file -
#     #This was not done here as this file is inside another directory - once this file is 
#     #moved to the /opt/linkprocess directory, it will be possible to import common.py and
#     #use the values defined in it for the anomaly ID
    anomaly_id = 43
    full_raw_log = raw_fortigate_log
    # get rawdata in log 
    raw_log = re.findall(r'rawdata\=\".*', raw_fortigate_log)
    if(len(raw_log) > 0):
        raw_log  = raw_log[0]
        raw_log_split = raw_log.split("rawdata=")
        raw_log_mssg = raw_log_split[1]
    else:
        raw_log  = raw_log_split = raw_log_mssg = ''

    # # get url in log 
    # raw_url = re.findall(r'url=(".*?"|\S+)', raw_fortigate_log)
    # if(len(raw_url) > 0):
    #     raw_url = raw_url[0]        
    #     # raw_url_mssg = raw_url_split[1]
    # else:
    #     raw_url = ''
    print(raw_log)
    if "type=traffic" in raw_log:
        raw_parse_log= re.sub(r'rawdata\=\".*', '',raw_log) # remove RawLog from full log
        raw_forti_log = re.sub(r'<[^>]*>', '', raw_parse_log)# remove<no> from log
        parsed_data = dict(re.findall(r'([^\s=]+)=(\"([^\"]*)\"|(\S+))', raw_forti_log))  # parse remaining log
        print(parsed_data)
    exit()
    # raw_initial_parse_log = re.sub(r'url=(".*?"|\S+)',"", raw_fortigate_log)# remove urlLog from full log
    # raw_parse_log= re.sub(r'rawdata\=\".*', '',raw_initial_parse_log) # remove RawLog from full log
    # raw_forti_log = re.sub(r'<[^>]*>', '', raw_parse_log)# remove<no> from log
    # parsed_data = dict(re.findall(r'(\S+)=(".*?"|\S+)', raw_forti_log))  # parse remaining log

    #time.sleep(2)
    #Keep variables ready
    #src_address = "122.209.177.232" #TODO: Debugging

    re_source_ip = re.compile(r'[0-9]+(?:\.[0-9]+){3}')
    ip_to_check = re.findall(re_source_ip, raw_log[0:40] )
    # try:
    #     doc_type = MAIN_SETTINGS['device_dict'][ip_to_check[0]].get('deviceType')
    # except:
    #     doc_type = None

    # print("99999999999999999",ip_to_check,'##',doc_type)
    # if doc_type is None:
    #     doc_type = "others"
    ['mtu', 'ui', 'countapp', 'rcvdpkt', 'cfgattr', 'policyname', 'waninfo="name=port1,bytes=177210180/1386387847,packets', 'vd', 'craction', 'eventtime', 'dstregion', 'rcvddelta', 'logid', 'apprisk', 'proto', 'hostname', 'waninfo="name=port1,bytes=257837585/2288735691,packets', 'field', 'policytype', 'dstport', 'status', 'ha_role', 'tunnelid', 'waninfo="name=port1,bytes=15366/1569089,packets', 'catdesc', 'tunnelip', 'user', 'reqtype', 'srcip', 'fctemssn', 'addr', 'trandisp', 'appcat', 'remip', 'srcport', 'sn', 'time', 'cpu']
    # Parsing the data from the rawlog
    dstip           = parsed_data.get('dstip','').replace('"',"").strip()
    vd              = parsed_data.get('vd','').replace('"',"").strip()
    app             = parsed_data.get('app','').replace('"',"").strip()
    direction       = parsed_data.get('direction','').replace('"',"").strip()
    rawdataid       = parsed_data.get('rawdataid','').replace('"',"").strip()
    date            = parsed_data.get('date','').replace('"',"").strip()
    srcintfrole     = parsed_data.get('srcintfrole','').replace('"',"").strip()
    dstintfrole     = parsed_data.get('dstintfrole','').replace('"',"").strip()
    apprisk         = parsed_data.get('apprisk','').replace('"',"").strip()
    tz              = parsed_data.get('tz','').replace('"',"").strip()
    service         = parsed_data.get('service','').replace('"',"").strip()
    proto           = parsed_data.get('proto','').replace('"',"").strip()
    eventtype       = parsed_data.get('eventtype','').replace('"',"").strip()
    devid           = parsed_data.get('devid','').replace('"',"").strip()
    time            = parsed_data.get('time','').replace('"',"").strip()
    msg             = parsed_data.get('msg','').replace('"',"").strip()
    dstport         = parsed_data.get('dstport','').replace('"',"").strip()
    type            = parsed_data.get('type','').replace('"',"").strip()
    eventtime       = parsed_data.get('eventtime','').replace('"',"").strip()
    incidentserialno= parsed_data.get('incidentserialno','').replace('"',"").strip()
    devname         = parsed_data.get('devname','').replace('"',"").strip()
    sessionid       = parsed_data.get('sessionid','').replace('"',"").strip()
    dstintf         = parsed_data.get('dstintf','').replace('"',"").strip()
    port1           = parsed_data.get('port1','').replace('"',"").strip()
    srcip           = parsed_data.get('srcip','').replace('"',"").strip()
    level           = parsed_data.get('level','').replace('"',"").strip()
    information     = parsed_data.get('information','').replace('"',"").strip()
    appcat          = parsed_data.get('appcat','').replace('"',"").strip()
    srcport         = parsed_data.get('srcport','').replace('"',"").strip()
    logid           = parsed_data.get('logid','').replace('"',"").strip()
    subtype         = parsed_data.get('subtype','').replace('"',"").strip()
    appid           = parsed_data.get('appid','').replace('"',"").strip()
    action          = parsed_data.get('action','').replace('"',"").strip()
    hostname        = parsed_data.get('hostname','').replace('"',"").strip()
    policyid        = parsed_data.get('policyid','').replace('"',"").strip()
    shapersentname  = parsed_data.get('shapersentname','').replace('"',"").strip()
    assigned        = parsed_data.get('assigned','').replace('"',"").strip()
    tranport        = parsed_data.get('tranport','').replace('"',"").strip()
    totalsession    = parsed_data.get('totalsession','').replace('"',"").strip()
    disk            = parsed_data.get('disk','').replace('"',"").strip()
    dstintfrole     = parsed_data.get('dstintfrole','').replace('"',"").strip()
    group           = parsed_data.get('group','').replace('"',"").strip()
    sync_type       = parsed_data.get('sync_type','').replace('"',"").strip()
    setuprate       = parsed_data.get('setuprate','').replace('"',"").strip()
    shapingpolicyid = parsed_data.get('shapingpolicyid','').replace('"',"").strip()
    fazlograte      = parsed_data.get('fazlograte','').replace('"',"").strip()
    cert_type       = parsed_data.get('cert-type','').replace('"',"").strip()
    sentpkt         = parsed_data.get('sentpkt','').replace('"',"").strip()
    name            = parsed_data.get('name','').replace('"',"").strip()
    nextstat        = parsed_data.get('nextstat','').replace('"',"").strip()
    shaperrcvdname  = parsed_data.get('shaperrcvdname','').replace('"',"").strip()
    bandwidth       = parsed_data.get('bandwidth','').replace('"',"").strip()
    dst_host        = parsed_data.get('dst_host','').replace('"',"").strip()
    stitchaction    = parsed_data.get('stitchaction','').replace('"',"").strip()
    dstcity         = parsed_data.get('dstcity','').replace('"',"").strip()
    cfgobj          = parsed_data.get('cfgobj','').replace('"',"").strip()
    profile         = parsed_data.get('profile','').replace('"',"").strip()
    sentbyte        = parsed_data.get('sentbyte','').replace('"',"").strip()
    sync_status     = parsed_data.get('sync_status','').replace('"',"").strip()
    crscore         = parsed_data.get('crscore','').replace('"',"").strip()
    srcintf         = parsed_data.get('srcintf','').replace('"',"").strip()
    duration        = parsed_data.get('duration','').replace('"',"").strip()
    cat             = parsed_data.get('cat','').replace('"',"").strip()
    transport       = parsed_data.get('transport','').replace('"',"").strip()
    stitch          = parsed_data.get('stitch','').replace('"',"").strip()
    dstinetsvc      = parsed_data.get('dstinetsvc','').replace('"',"").strip()
    dstcountry      = parsed_data.get('dstcountry','').replace('"',"").strip()
    countweb        = parsed_data.get('countweb','').replace('"',"").strip()
    disklograte     = parsed_data.get('disklograte','').replace('"',"").strip()
    method          = parsed_data.get('method','').replace('"',"").strip()
    tunneltype      = parsed_data.get('tunneltype','').replace('"',"").strip()
    mem             = parsed_data.get('mem','').replace('"',"").strip()
    ha_group        = parsed_data.get('ha_group','').replace('"',"").strip()
    reason          = parsed_data.get('reason','').replace('"',"").strip()
    sysuptime       = parsed_data.get('sysuptime','').replace('"',"").strip()
    dstreputation   = parsed_data.get('dstreputation','').replace('"',"").strip()
    sentdelta       = parsed_data.get('sentdelta','').replace('"',"").strip()
    rcvdbyte        = parsed_data.get('rcvdbyte','').replace('"',"").strip()
    srccountry      = parsed_data.get('srccountry','').replace('"',"").strip()
    authserver      = parsed_data.get('authserver','').replace('"',"").strip()
    utmaction       = parsed_data.get('utmaction','').replace('"',"").strip()
    transip         = parsed_data.get('transip','').replace('"',"").strip()
    crlevel         = parsed_data.get('crlevel','').replace('"',"").strip()
    shaperdropsentbyte = parsed_data.get('shaperdropsentbyte','').replace('"',"").strip()
    gateway         = parsed_data.get('gateway','').replace('"',"").strip()
    cfgpath         = parsed_data.get('cfgpath','').replace('"',"").strip()
    msg             = parsed_data.get('msg','').replace('"',"").strip()
    logdesc         = parsed_data.get('logdesc','').replace('"',"").strip()
    freediskstorage = parsed_data.get('freediskstorage','').replace('"',"").strip()
    shaperdroprcvdbyte = parsed_data.get('shaperdroprcvdbyte','').replace('"',"").strip()
    tranip          = parsed_data.get('tranip','').replace('"',"").strip()
    centralnatid    = parsed_data.get('centralnatid','').replace('"',"").strip()
    vcluster        = parsed_data.get('vcluster','').replace('"',"").strip()
            # = parsed_data.get('','').replace('"',"").strip()
            # = parsed_data.get('','').replace('"',"").strip()
            # = parsed_data.get('','').replace('"',"").strip()
            # = parsed_data.get('','').replace('"',"").strip()
            # = parsed_data.get('','').replace('"',"").strip()
            # = parsed_data.get('','').replace('"',"").strip()
            # = parsed_data.get('','').replace('"',"").strip()
            # = parsed_data.get('','').replace('"',"").strip()
            # = parsed_data.get('','').replace('"',"").strip()
            # = parsed_data.get('','').replace('"',"").strip()
      
    
    
    exit()








    # src_address                    = parsed_data.get('SIP','').replace('"',"").strip()
    # dest_address                   = parsed_data.get('DIP','').replace('"',"").strip()
    # dest_port                      = parsed_data.get('DPort','').replace('"',"").strip()
    # src_port                       = parsed_data.get('SPort','').replace('"',"").strip()
    # dest_mac                       = parsed_data.get('DMAC','').replace('"',"").strip()
    # src_mac                        = parsed_data.get('SMAC','').replace('"',"").strip()
    # msg_date                       = parsed_data.get('MsgDate','').replace('"',"").strip()
    # msg_classname                  = parsed_data.get('MsgClassName','').replace('"',"").strip()
    # bytes_total                    = parsed_data.get('Size','').replace('"',"").strip()
    # groups                         = parsed_data.get('Group','').replace('"',"").strip()
    # hash_                          = parsed_data.get('Hash','').replace('"',"").strip()
    # file_hash                      = parsed_data.get('Hash','').replace('"',"").strip()
    # threat_name                    = parsed_data.get('ThreatName','').replace('"',"").strip()
    # command                        = parsed_data.get('Command','').replace('"',"").strip()
    # destination_hostname           = parsed_data.get('DName','').replace('"',"").strip()
    # source_hostname                = parsed_data.get('SName','').replace('"',"").strip()
    # log_source_name                = parsed_data.get('LogSourceName','').replace('"',"").strip()
    # action_data                    = parsed_data.get('Action','').replace('"',"").strip()
    # amount_data                    = parsed_data.get('Amount','').replace('"',"").strip()
    # _Account                       = parsed_data.get('Account','').replace('"',"").strip()
    # _Login                         = parsed_data.get('Login','').replace('"',"").strip()
    # message_mpe                    = parsed_data.get('MPERuleName','').replace('"',"").strip()
    # url_                           = parsed_data.get('URL','').replace('"',"").strip()
    # country                        = parsed_data.get('OriginLocationName','').replace('"',"").strip()
    # aggregate                      = parsed_data.get('Aggregate','').replace('"',"").strip()
    # archive                        = parsed_data.get('Archive','').replace('"',"").strip()
    # bytes_in                       = parsed_data.get('BytesIn','').replace('"',"").strip()
    # bytes_out                      = parsed_data.get('BytesOut','').replace('"',"").strip()
    # collection_sequence            = parsed_data.get('CollectionSequence','').replace('"',"").strip()
    # common_eventid                 = parsed_data.get('CommonEventId','').replace('"',"").strip()
    # common_event_name              = parsed_data.get('CommonEventName','').replace('"',"").strip()
    # cve                            = parsed_data.get('CVE','').replace('"',"").strip()
    # date_inserted                  = parsed_data.get('DateInserted','').replace('"',"").strip()
    # dinterface                     = parsed_data.get('DInterface','').replace('"',"").strip()
    # direction                      = parsed_data.get('Direction','').replace('"',"").strip()
    # direction_name                 = parsed_data.get('DirectionName','').replace('"',"").strip()
    # dname_parsed                   = parsed_data.get('DNameParsed','').replace('"',"").strip()
    # dname_resolved                 = parsed_data.get('DNameResolved','').replace('"',"").strip()
    # dnat_ip                        = parsed_data.get('DNATIP','').replace('"',"").strip()
    # dnat_port                      = parsed_data.get('DNATPort','').replace('"',"").strip()
    # domain                         = parsed_data.get('Domain','').replace('"',"").strip()
    # domain_origin                  = parsed_data.get('DomainOrigin','').replace('"',"").strip()
    # drop_log                       = parsed_data.get('DropLog','').replace('"',"").strip()
    # drop_raw                       = parsed_data.get('DropRaw','').replace('"',"").strip()
    # duration                       = parsed_data.get('Duration','').replace('"',"").strip()
    # entity_id                      = parsed_data.get('EntityId','').replace('"',"").strip()
    # entity_name                    = parsed_data.get('EntityName','').replace('"',"").strip()
    # event_classification           = parsed_data.get('EventClassification','').replace('"',"").strip()
    # event_commoneventid            = parsed_data.get('EventCommonEventID','').replace('"',"").strip()
    # false_alarmrating              = parsed_data.get('FalseAlarmRating','').replace('"',"").strip()
    # forward                        = parsed_data.get('Forward','').replace('"',"").strip()
    # forwardto_logmart              = parsed_data.get('ForwardToLogMart','').replace('"',"").strip()
    # glpr_assigned_rbp              = parsed_data.get('GLPRAssignedRBP','').replace('"',"").strip()
    # hasbeeninserted_emdb           = parsed_data.get('HasBeenInserted_EMDB','').replace('"',"").strip()
    # hasbeenqueued_archiving        = parsed_data.get('HasBeenQueued_Archiving','').replace('"',"").strip()
    # hasbeenqueued_eventprocessor   = parsed_data.get('HasBeenQueued_EventProcessor','').replace('"',"").strip()
    # hasbeenqueued_logprocessor     = parsed_data.get('HasBeenQueued_LogProcessor','').replace('"',"").strip()
    # hostid                         = parsed_data.get('HostID','').replace('"',"").strip()
    # ignore_global_rbpcriteria      = parsed_data.get('IgnoreGlobalRBPCriteria','').replace('"',"").strip()
    # impacted_entityid              = parsed_data.get('ImpactedEntityId','').replace('"',"").strip()
    # impacted_entityname            = parsed_data.get('ImpactedEntityName','').replace('"',"").strip()
    # impacted_hostid                = parsed_data.get('ImpactedHostId','').replace('"',"").strip()
    # impacted_hostname              = parsed_data.get('ImpactedHostName','').replace('"',"").strip()
    # impacted_locationkey           = parsed_data.get('ImpactedLocationKey','').replace('"',"").strip()
    # impacted_locationname          = parsed_data.get('ImpactedLocationName','').replace('"',"").strip()
    # impacted_networkid             = parsed_data.get('ImpactedNetworkId','').replace('"',"").strip()
    # impacted_networkname           = parsed_data.get('ImpactedNetworkName','').replace('"',"").strip()
    # impacted_zoneenum              = parsed_data.get('ImpactedZoneEnum','').replace('"',"").strip()
    # impacted_zonename              = parsed_data.get('ImpactedZoneName','').replace('"',"").strip()
    # isdnameparsedvalue             = parsed_data.get('IsDNameParsedValue','').replace('"',"").strip()
    # isremote                       = parsed_data.get('IsRemote','').replace('"',"").strip()
    # issnameparsedvalue             = parsed_data.get('IsSNameParsedValue','').replace('"',"").strip()
    # itemsin                        = parsed_data.get('ItemsIn','').replace('"',"").strip()
    # itemsout                       = parsed_data.get('ItemsOut','').replace('"',"").strip()
    # ldsversion                     = parsed_data.get('LDSVERSION','').replace('"',"").strip()
    # logmartmode                    = parsed_data.get('LogMartMode','').replace('"',"").strip()
    # log_sourceid                   = parsed_data.get('LogSourceId','').replace('"',"").strip()
    # mediator_msgid                 = parsed_data.get('MediatorMsgID','').replace('"',"").strip()
    # mediator_sessionid             = parsed_data.get('MediatorSessionID','').replace('"',"").strip()
    # mperuleid                      = parsed_data.get('MPERuleId','').replace('"',"").strip()
    # msg_class_id                   = parsed_data.get('MsgClassId','').replace('"',"").strip()
    # msg_class_typeid               = parsed_data.get('MsgClassTypeId','').replace('"',"").strip()
    # msg_class_typename             = parsed_data.get('MsgClassTypeName','').replace('"',"").strip()
    # msg_count                      = parsed_data.get('MsgCount','').replace('"',"").strip()
    # msg_date_origin                = parsed_data.get('MsgDateOrigin','').replace('"',"").strip()
    # msg_source_hostid              = parsed_data.get('MsgSourceHostID','').replace('"',"").strip()
    # msg_source_typeid              = parsed_data.get('MsgSourceTypeId','').replace('"',"").strip()
    # msg_source_typename            = parsed_data.get('MsgSourceTypeName','').replace('"',"").strip()
    # normal_msgdate                 = parsed_data.get('NormalMsgDate','').replace('"',"").strip()
    # object                         = parsed_data.get('Object','').replace('"',"").strip()
    # object_name                    = parsed_data.get('ObjectName','').replace('"',"").strip()
    # object_type                    = parsed_data.get('ObjectType','').replace('"',"").strip()
    # origin_entityid                = parsed_data.get('OriginEntityId','').replace('"',"").strip()
    # origin_entityname              = parsed_data.get('OriginEntityName','').replace('"',"").strip()
    # origin_hostid                  = parsed_data.get('OriginHostId','').replace('"',"").strip()
    # origin_hostname                = parsed_data.get('OriginHostName','').replace('"',"").strip()
    # origin_locationkey             = parsed_data.get('OriginLocationKey','').replace('"',"").strip()
    # origin_locationname            = parsed_data.get('OriginLocationName','').replace('"',"").strip()
    # origin_networkid               = parsed_data.get('OriginNetworkId','').replace('"',"").strip()
    # origin_networkname             = parsed_data.get('OriginNetworkName','').replace('"',"").strip()
    # origin_zoneenum                = parsed_data.get('OriginZoneEnum','').replace('"',"").strip()
    # origin_zonename                = parsed_data.get('OriginZoneName','').replace('"',"").strip()
    # parent_processid               = parsed_data.get('ParentProcessId','').replace('"',"").strip()
    # parent_processname             = parsed_data.get('ParentProcessName','').replace('"',"").strip()
    # parent_processpath             = parsed_data.get('ParentProcessPath','').replace('"',"").strip()
    # pid                            = parsed_data.get('PID','').replace('"',"").strip()
    # policy                         = parsed_data.get('Policy','').replace('"',"").strip()
    # priority                       = parsed_data.get('Priority','').replace('"',"").strip()
    # process                        = parsed_data.get('Process','').replace('"',"").strip()
    # protocol_id                    = parsed_data.get('ProtocolId','').replace('"',"").strip()
    # protocol_name                  = parsed_data.get('ProtocolName','').replace('"',"").strip()
    # quantity                       = parsed_data.get('Quantity','').replace('"',"").strip()
    # rate                           = parsed_data.get('Rate','').replace('"',"").strip()
    # reason                         = parsed_data.get('Reason','').replace('"',"").strip()
    # recipient                      = parsed_data.get('Recipient','').replace('"',"").strip()
    # recipient_identity             = parsed_data.get('RecipientIdentity','').replace('"',"").strip()
    # recipient_identitycompany      = parsed_data.get('RecipientIdentityCompany','').replace('"',"").strip()
    # recipient_identitydepartment   = parsed_data.get('RecipientIdentityDepartment','').replace('"',"").strip()
    # recipient_identitydomain       = parsed_data.get('RecipientIdentityDomain','').replace('"',"").strip()
    # recipient_identityid           = parsed_data.get('RecipientIdentityID','').replace('"',"").strip()
    # recipient_identitytitle        = parsed_data.get('RecipientIdentityTitle','').replace('"',"").strip()
    # resolved_impactedname          = parsed_data.get('ResolvedImpactedName','').replace('"',"").strip()
    # resolved_originname            = parsed_data.get('ResolvedOriginName','').replace('"',"").strip()
    # responsecode                   = parsed_data.get('ResponseCode','').replace('"',"").strip()
    # result                         = parsed_data.get('Result','').replace('"',"").strip()
    # riskrating                     = parsed_data.get('RiskRating','').replace('"',"").strip()
    # root_entityid                  = parsed_data.get('RootEntityId','').replace('"',"").strip()
    # root_entityname                = parsed_data.get('RootEntityName','').replace('"',"").strip()
    # sender                         = parsed_data.get('Sender','').replace('"',"").strip()
    # sender_identity                = parsed_data.get('SenderIdentity','').replace('"',"").strip()
    # sender_identitycompany         = parsed_data.get('SenderIdentityCompany','').replace('"',"").strip()
    # sender_identitydepartment      = parsed_data.get('SenderIdentityDepartment','').replace('"',"").strip()
    # sender_identitydomain          = parsed_data.get('SenderIdentityDomain','').replace('"',"").strip()
    # sender_identityid              = parsed_data.get('SenderIdentityID','').replace('"',"").strip()
    # sender_identitytitle           = parsed_data.get('SenderIdentityTitle','').replace('"',"").strip()
    # serialnumber                   = parsed_data.get('SerialNumber','').replace('"',"").strip()
    # service_id                     = parsed_data.get('ServiceId','').replace('"',"").strip()
    # service_name                   = parsed_data.get('ServiceName','').replace('"',"").strip()
    # session                        = parsed_data.get('Session','').replace('"',"").strip()
    # session_type                   = parsed_data.get('SessionType','').replace('"',"").strip()
    # severity                       = parsed_data.get('Severity','').replace('"',"").strip()
    # sinterface                     = parsed_data.get('SInterface','').replace('"',"").strip()
    # sname_parsed                   = parsed_data.get('SNameParsed','').replace('"',"").strip()
    # sname_resolved                 = parsed_data.get('SNameResolved','').replace('"',"").strip()
    # snatip                         = parsed_data.get('SNATIP','').replace('"',"").strip()
    # snatport                       = parsed_data.get('SNATPort','').replace('"',"").strip()
    # status                         = parsed_data.get('Status','').replace('"',"").strip()
    # subject                        = parsed_data.get('Subject','').replace('"',"").strip()
    # system_monitorid               = parsed_data.get('SystemMonitorID','').replace('"',"").strip()
    # threatid                       = parsed_data.get('ThreatId','').replace('"',"").strip()
    # uniqueid                       = parsed_data.get('UniqueID','').replace('"',"").strip()
    # useragent                      = parsed_data.get('UserAgent','').replace('"',"").strip()
    # user_impacted_identity         = parsed_data.get('UserImpactedIdentity','').replace('"',"").strip()
    # user_impacted_identitycompany  = parsed_data.get('UserImpactedIdentityCompany','').replace('"',"").strip()
    # user_impacted_identitydomain   = parsed_data.get('UserImpactedIdentityDomain','').replace('"',"").strip()
    # user_impacted_identityid       = parsed_data.get('UserImpactedIdentityID','').replace('"',"").strip()
    # user_impacted_identitytitle    = parsed_data.get('UserImpactedIdentityTitle','').replace('"',"").strip()
    # user_origin_identity           = parsed_data.get('UserOriginIdentity','').replace('"',"").strip()
    # user_origin_identitycompany    = parsed_data.get('UserOriginIdentityCompany','').replace('"',"").strip()
    # user_origin_identitydepartment = parsed_data.get('UserOriginIdentityDepartment','').replace('"',"").strip()
    # user_origin_identitydomain     = parsed_data.get('UserOriginIdentityDomain','').replace('"',"").strip()
    # user_origin_identityid         = parsed_data.get('UserOriginIdentityID','').replace('"',"").strip()
    # user_origin_identitytitle      = parsed_data.get('UserOriginIdentityTitle','').replace('"',"").strip()
    # vendorinfo                     = parsed_data.get('VendorInfo','').replace('"',"").strip()
    # vendormsgid                    = parsed_data.get('VendorMsgID','').replace('"',"").strip()
    # version                        = parsed_data.get('Version','').replace('"',"").strip()

    #log_source_ip       = re.findall('rsyslog_host=(.*?)rsyslog_from', raw_fortigate_log)[0].strip() #TODO: handle missing values
    #TODO: Debugging Validating source and destination IP addresses
    
    if validate_ip(src_address ) is False :
        try :
            raw_log            = raw_log_mssg
        except Exception as err:
            print(err)
            return True          
            
        raw_enriched = extract_from_raw_msg(raw_log)
        src_address = raw_enriched['sip']
        dest_address = raw_enriched['dip']
        dest_port = raw_enriched['sport']
        src_port = raw_enriched['dport']
        
    # if validate_ip(src_address ) is False :
        # src_address = re.findall(re_src_ip_custom, raw_log )
        # src_port = re.findall( re_src_port_custom, raw_log )
    # if validate_ip(dest_address ) is False :
        # dest_address = re.findall( re_dst_ip_custom, raw_log )
        # dest_port = re.findall( re_dst_port_custom, raw_log )
        
    dip_is_empty = 0
    sip_is_empty = 0
    
    if validate_ip(src_address ) and validate_ip(dest_address) is False:
        dest_address = '0.0.0.0'
        dip_is_empty = 1
    elif validate_ip(src_address) is False and validate_ip(dest_address):
        src_address ='0.0.0.0'
        sip_is_empty = 1

    # re_source_ip doest exist , checking for hostname   
    # <pre> Timestatmp hostname     --- > logrhythm Meta format for device log 
    if( (syslog_hostname is None)  or (syslog_hostname == "")):
        re_source_ip = re.compile(r'[0-9]+(?:\.[0-9]+){3}')
        ip = re.findall( re_source_ip, full_raw_log[0:15] )

        try :
            syslog_hostname = ip[1]
        except Exception as err:
            # logger_t.error(err)
            # logger_t.error(str(traceback.format_exc()))
            syslog_hostname= ""
            #ask doubt of the exception error ip_host_name
            ip_host_name = full_raw_log[0:40]
        
        # if syslog_hostname is None:
        # if( (syslog_hostname is None)  or (syslog_hostname == "")):  
        #     if ip_to_check[0] in MAIN_SETTINGS['device_dict'].keys():
        #         syslog_hostname = MAIN_SETTINGS['device_dict'][ip_to_check[0]].get('name')
        #     else:
        #         syslog_hostname = ''

    # if ip_to_check[0] in MAIN_SETTINGS['device_dict'].keys():
    #     product_name = MAIN_SETTINGS['device_dict'][ip_to_check[0]].get('product')
    #     product_vendor = MAIN_SETTINGS['device_dict'][ip_to_check[0]].get('vendor')
    # else:
    #     product_name = ''
    #     product_vendor = ''

    try:
        # event_vendor_id = re.findall('VendorMsgID=\"(.*?)\"', raw_fortigate_log)[0]
        event_vendor_id     = parsed_data.get('VendorMsgID','').replace('"',"")
        
        #ask where is else what to do in this else case
        if event_vendor_id == "113019" or event_vendor_id == "722051" or  "globalprotect" in raw_fortigate_log.lower() or  "citrix netscaler" in raw_fortigate_log.lower() or  "PPNS01" in raw_fortigate_log or  "ppns01" in raw_fortigate_log.lower(): 
            # print("............................ Event Vendor Id", event_vendor_id )
            # if event_vendor_id == '113019':
            #     with open('/data/113019somefile2.txt', 'a') as the_file:
            #         the_file.write(raw_fortigate_log)


            # _MsgDate = re.findall('MsgDate=\"(.*?)\"', raw_fortigate_log)[0]
            _MsgDate = msg_date
            try:
                _epoc_time = obj_datefinder.find_dates_syslog(_MsgDate.strip())[1].strftime("%s")
            except:
                _epoc_time = time.time()
            #_epoc_time ="1592124844"

            _rawMsg = raw_log_mssg
            #time.sleep(10)
            _attributes = {'type':'logrhythm','message_log_time': _epoc_time,'logrhythm_date':_MsgDate}

            # if event_vendor_id == '113019':
            #     with open('/data/113019somefile4.txt', 'a') as the_file:
            #         the_file.write(_rawMsg)
            try :
                print("*************** Processing vpn logs ********")
                obj_vpnlogparsing.logParser(_rawMsg,_attributes)
            except Exception as err: 
                if event_vendor_id == '113019':
                    with open('/data/vpn_log_parser_error.txt', 'a') as the_file:
                        the_file.write(err)
                    pass
        #Else is added for testing
        # else:
        #     print('******************** not coming inside condition *****************')
        #     exit()

    except Exception as err:
        print(err)
        #time.sleep(10)
        pass 

    #log_source_ip = log_source_ip
    if syslog_hostname not in log_source_ip_lst:
        log_source_ip_lst.append(syslog_hostname)
    
    try :
        # event_msg_id = re.findall('MsgClassId=\"(.*?)\"', raw_fortigate_log)[0]
        event_msg_id         = parsed_data.get('MsgClassId','').replace('"',"")
        attack_type  = eventid_msgmap[event_msg_id] 
    except Exception as err:
        print(".......................",err)
        # attack_type         = re.findall('CommonEventName=\"(.*?)\"', raw_fortigate_log)[0]#TODO: handle missing values/errors    
        # attack_type         = ""
        attack_type         = msg_classname
        event_msg_id        = ''
        pass

    log_time = parse_datetime(msg_date)
    if log_time is not None:
        log_time=int(log_time.strftime('%s'))*1000
    else:
        log_time = int(datetime.now().strftime('%s'))*1000
    
    #Setting up the dictionary that will contain information about the event 
    # event_to_send_to_es = dict.fromkeys(['REMOTE_IP', 'REMOTE_MAC','REMOTE_PORT', 'LOCAL_IP','LOCAL_MAC', 'LOCAL_PORT', 'LogSource','time', 'attack_type', 'direction'])
    event_to_send_to_es = dict.fromkeys(['time'])
        
    #Setting up other variables that will be used for temporary purposes
    is_src_blank    = False
    is_dest_blank   = False
    
    #Setting up variables for information common to all device log types
    if not parsed_data.get('sensor'):
        event_to_send_to_es['sensor'] = "master"
    if full_raw_log is None:
        event_to_send_to_es['raw_message'] = "no data returned" 
    
    event_to_send_to_es['source_ip'] = src_address
    event_to_send_to_es['source_port'] = int(src_port) if src_port else 0
    event_to_send_to_es['source_mac'] = src_mac
    event_to_send_to_es['log_source_ip']          = syslog_hostname 
    event_to_send_to_es['time']                   = log_time
    event_to_send_to_es['event_type']             = attack_type
    event_to_send_to_es['raw_message']            = full_raw_log
    event_to_send_to_es['source_user']            = _Login
    event_to_send_to_es['destination_user']       = _Account
    event_to_send_to_es['event_id']               = int(event_msg_id) if event_msg_id else 0
    event_to_send_to_es['bytes_total']            = int(bytes_total) if bytes_total else 0
    event_to_send_to_es['destination_hostname']   = destination_hostname
    event_to_send_to_es['groups']                 = groups
    event_to_send_to_es['hash']                   = hash_
    event_to_send_to_es['file_hash']              = file_hash
    event_to_send_to_es['threat_name']            = threat_name
    event_to_send_to_es['command']                = command
    event_to_send_to_es['event_name']             = common_event_name
    event_to_send_to_es['data']                   = raw_log_mssg
    event_to_send_to_es['source_hostname']        = source_hostname
    event_to_send_to_es['country']                = country
    event_to_send_to_es['product_name']           = product_name
    event_to_send_to_es['product_vendor']         = product_vendor
    event_to_send_to_es['action']                 = action_data
    event_to_send_to_es['log_source_name']        = log_source_name
    event_to_send_to_es['destination_ip']         = dest_address
    event_to_send_to_es['destination_port']       = int(dest_port) if dest_port else 0
    event_to_send_to_es['destination_mac']        = dest_mac
    event_to_send_to_es['amount']                 = amount_data
    # event_to_send_to_es['Account']                = _Account # repeating
    # event_to_send_to_es['Login']                  = _Login # repeating
    event_to_send_to_es['bytes_in']               = bytes_in
    event_to_send_to_es['bytes_out']              = bytes_out
    event_to_send_to_es['direction']              = direction
    event_to_send_to_es['product_type']           = doc_type
    event_to_send_to_es['product_hostname']       = dname_resolved
    #event_to_send_to_es['category_id']            = int(event_msg_id)#
    # event_to_send_to_es['message_mpe'] = message_mpe #duplicate
    event_to_send_to_es['message']                = message_mpe
    event_to_send_to_es['message_date']           = msg_date
    event_to_send_to_es['message_classname']      = msg_classname
    event_to_send_to_es['application']            = url_
    event_to_send_to_es['url'] = url_ #duplicate
    event_to_send_to_es['aggregate']              = aggregate
    event_to_send_to_es['archive']                = archive
    event_to_send_to_es['collection_sequence']    = int(collection_sequence) if collection_sequence else 0
    event_to_send_to_es['common_event_id']        = int(common_eventid) if common_eventid else 0
    event_to_send_to_es['cve']                    = cve
    event_to_send_to_es['date_inserted']          = date_inserted
    event_to_send_to_es['dinterface']             = dinterface
    event_to_send_to_es['direction_name']         = direction_name
    event_to_send_to_es['dname_parsed']           = dname_parsed
    # event_to_send_to_es['dname_resolved']         = dname_resolved
    event_to_send_to_es['dnat_ip']                = dnat_ip
    event_to_send_to_es['dnat_port']              = dnat_port
    event_to_send_to_es['domain']                 = domain
    event_to_send_to_es['domain_origin']          = domain_origin
    event_to_send_to_es['drop_log'] = drop_log
    event_to_send_to_es['drop_raw'] = drop_raw
    event_to_send_to_es['duration'] = duration
    event_to_send_to_es['entity_id'] = int(entity_id) if entity_id else 0
    event_to_send_to_es['entity_name'] = entity_name
    event_to_send_to_es['event_classification'] = event_classification
    event_to_send_to_es['event_common_eventid'] = event_commoneventid
    event_to_send_to_es['false_alarm_rating'] = int(false_alarmrating) if false_alarmrating else 0
    event_to_send_to_es['forward'] = forward
    event_to_send_to_es['forwardto_logmart'] = forwardto_logmart
    event_to_send_to_es['glpr_assigned_rbp'] = glpr_assigned_rbp
    event_to_send_to_es['hasbeeninserted_emdb'] = hasbeeninserted_emdb
    event_to_send_to_es['hasbeenqueued_archiving'] = hasbeenqueued_archiving
    event_to_send_to_es['hasbeenqueued_event_processor'] = hasbeenqueued_eventprocessor
    event_to_send_to_es['hasbeenqueued_log_processor'] = hasbeenqueued_logprocessor
    event_to_send_to_es['hostid'] = int(hostid) if hostid else 0
    event_to_send_to_es['ignore_global_rbp_criteria'] = ignore_global_rbpcriteria
    event_to_send_to_es['impacted_entity_id'] = int(impacted_entityid) if impacted_entityid else 0
    event_to_send_to_es['impacted_entity_name'] = impacted_entityname
    event_to_send_to_es['impacted_host_id'] = impacted_hostid
    event_to_send_to_es['impacted_host_name'] = impacted_hostname
    event_to_send_to_es['impacted_location_key'] = impacted_locationkey
    event_to_send_to_es['impacted_location_name'] = impacted_locationname
    event_to_send_to_es['impacted_network_id'] = impacted_networkid
    event_to_send_to_es['impacted_network_name'] = impacted_networkname
    event_to_send_to_es['impacted_zonee_num'] = int(impacted_zoneenum) if impacted_zoneenum else 0
    event_to_send_to_es['impacted_zone_name'] = impacted_zonename
    event_to_send_to_es['is_dname_parsed_value'] = isdnameparsedvalue
    event_to_send_to_es['is_remote'] = isremote
    event_to_send_to_es['is_sname_parsed_value'] = issnameparsedvalue
    event_to_send_to_es['items_in'] = itemsin
    event_to_send_to_es['items_out'] = itemsout
    event_to_send_to_es['ldsversion'] = ldsversion
    event_to_send_to_es['logmart_mode'] = int(logmartmode) if logmartmode else 0
    event_to_send_to_es['log_source_id'] = int(log_sourceid) if log_sourceid else 0
    event_to_send_to_es['mediator_msg_id'] = int(mediator_msgid) if mediator_msgid else 0
    event_to_send_to_es['mediator_session_id'] = int(mediator_sessionid) if mediator_sessionid else 0
    event_to_send_to_es['mperuleid'] = int(mperuleid) if mperuleid else 0
    event_to_send_to_es['message_class_id'] = int(msg_class_id) if msg_class_id else 0
    event_to_send_to_es['message_class_type_id'] = int(msg_class_typeid) if msg_class_typeid else 0
    event_to_send_to_es['message_class_type_name'] = msg_class_typename
    event_to_send_to_es['message_count'] = int(msg_count) if msg_count else 0
    event_to_send_to_es['message_date_origin'] = int(msg_date_origin) if msg_date_origin else 0
    event_to_send_to_es['message_source_host_id'] = int(msg_source_hostid) if msg_source_hostid else 0
    event_to_send_to_es['message_source_type_id'] = int(msg_source_typeid) if msg_source_typeid else 0
    event_to_send_to_es['message_source_type_name'] = msg_source_typename
    event_to_send_to_es['normal_message_date'] = normal_msgdate
    event_to_send_to_es['object'] = object
    event_to_send_to_es['object_name'] = object_name
    event_to_send_to_es['object_type'] = object_type
    event_to_send_to_es['origin_entity_id'] = int(origin_entityid) if origin_entityid else 0
    event_to_send_to_es['origin_entity_name'] = origin_entityname
    event_to_send_to_es['origin_host_id'] = origin_hostid
    event_to_send_to_es['origin_host_name'] = origin_hostname
    event_to_send_to_es['origin_location_key'] = origin_locationkey
    event_to_send_to_es['origin_location_name'] = origin_locationname
    event_to_send_to_es['origin_network_id'] = int(origin_networkid) if origin_networkid else 0
    event_to_send_to_es['origin_network_name'] = origin_networkname
    event_to_send_to_es['origin_zone_enum'] = int(origin_zoneenum) if origin_zoneenum else 0
    event_to_send_to_es['origin_zone_name'] = origin_zonename
    event_to_send_to_es['parent_process_id'] = parent_processid
    event_to_send_to_es['parent_process_name'] = parent_processname
    event_to_send_to_es['parent_process_path'] = parent_processpath
    event_to_send_to_es['pid'] = pid
    event_to_send_to_es['policy'] = policy
    event_to_send_to_es['priority'] = int(priority) if priority else 0
    event_to_send_to_es['process'] = process
    event_to_send_to_es['protocol_id'] = protocol_id
    event_to_send_to_es['protocol_name'] = protocol_name
    event_to_send_to_es['quantity'] = quantity
    event_to_send_to_es['rate'] = rate
    event_to_send_to_es['reason'] = reason
    event_to_send_to_es['recipient'] = recipient
    event_to_send_to_es['recipient_identity'] = recipient_identity
    event_to_send_to_es['recipient_identity_company'] = recipient_identitycompany
    event_to_send_to_es['recipient_identity_department'] = recipient_identitydepartment
    event_to_send_to_es['recipient_identity_domain'] = recipient_identitydomain
    event_to_send_to_es['recipient_identity_id'] = recipient_identityid
    event_to_send_to_es['recipient_identity_title'] = recipient_identitytitle
    event_to_send_to_es['resolved_impacted_name'] = resolved_impactedname
    event_to_send_to_es['resolved_origin_name'] = resolved_originname
    event_to_send_to_es['responsecode'] = int(responsecode) if responsecode else 0
    event_to_send_to_es['result'] = result
    event_to_send_to_es['risk_rating'] = int(riskrating) if riskrating else 0
    event_to_send_to_es['root_entity_id'] = int(root_entityid) if root_entityid else 0
    event_to_send_to_es['root_entity_name'] = root_entityname
    event_to_send_to_es['sender'] = sender
    event_to_send_to_es['sender_identity'] = sender_identity
    event_to_send_to_es['sender_identity_company'] = sender_identitycompany
    event_to_send_to_es['sender_identity_department'] = sender_identitydepartment
    event_to_send_to_es['sender_identity_domain'] = sender_identitydomain
    event_to_send_to_es['sender_identity_id'] = sender_identityid
    event_to_send_to_es['sender_identity_title'] = sender_identitytitle
    event_to_send_to_es['serialnumber'] = serialnumber
    event_to_send_to_es['service_id'] = int(service_id) if service_id else 0
    event_to_send_to_es['service_name'] = service_name
    event_to_send_to_es['session'] = session
    event_to_send_to_es['session_type'] = session_type
    event_to_send_to_es['severity'] = severity
    event_to_send_to_es['sinterface'] = sinterface
    event_to_send_to_es['sname_parsed'] = sname_parsed
    event_to_send_to_es['sname_resolved'] = sname_resolved
    event_to_send_to_es['snatip'] = snatip
    event_to_send_to_es['snatport'] = snatport
    event_to_send_to_es['status'] = status
    event_to_send_to_es['subject'] = subject
    event_to_send_to_es['system_monitor_id'] = int(system_monitorid) if system_monitorid else 0
    event_to_send_to_es['threatid'] = threatid
    event_to_send_to_es['uniqueid'] = uniqueid
    event_to_send_to_es['useragent'] = useragent
    event_to_send_to_es['user_impacted_identity'] = user_impacted_identity
    event_to_send_to_es['user_impacted_identity_company'] = user_impacted_identitycompany
    event_to_send_to_es['user_impacted_identity_domain'] = user_impacted_identitydomain
    event_to_send_to_es['user_impacted_identity_id'] = user_impacted_identityid
    event_to_send_to_es['user_impacted_identity_title'] = user_impacted_identitytitle
    event_to_send_to_es['user_origin_identity'] = user_origin_identity
    event_to_send_to_es['user_origin_identity_company'] = user_origin_identitycompany
    event_to_send_to_es['user_origin_identity_department'] = user_origin_identitydepartment
    event_to_send_to_es['user_origin_identity_domain'] = user_origin_identitydomain
    event_to_send_to_es['user_origin_identity_id'] = int(user_origin_identityid) if user_origin_identityid else 0
    event_to_send_to_es['user_origin_identity_title'] = user_origin_identitytitle
    event_to_send_to_es['vendor_info'] = vendorinfo
    event_to_send_to_es['vendor_message_id'] = vendormsgid
    event_to_send_to_es['version'] = version
    event_to_send_to_es['timeepoch'] = int(log_time/1000)

    
#     #if not is_src_blank and not is_dest_blank:   
    
    if validate_ip(src_address) and validate_ip(dest_address):
        if ((IP(str(src_address)).iptype() == "PUBLIC") and (IP(str(dest_address)).iptype() == "PRIVATE")):
            event_to_send_to_es['direction']    = 'in'
        elif ((IP(str(src_address)).iptype() == "PRIVATE") and (IP(str(dest_address)).iptype() == "PUBLIC")):
            event_to_send_to_es['direction']    = 'out'
        else:
            event_to_send_to_es['direction'] = 'L2L'

            
        if dip_is_empty:
            dest_address=''
            # dest_port=''

        if sip_is_empty:
            src_address=''
            # src_port=''
        # event_to_send_to_es['REMOTE_IP']    = dest_address
        # event_to_send_to_es['REMOTE_PORT']  = int(dest_port)
        # event_to_send_to_es['LOCAL_IP']     = src_address
        # event_to_send_to_es['LOCAL_PORT']   = int(src_port)
        # if src_mac:
        #     event_to_send_to_es['LOCAL_MAC']    = src_mac
        # else:
        #     if not sip_is_empty:
        #         src_mac = get_mac_from_redis(src_address)
        #         if not src_mac:
        #             src_mac=''
        #     else:
        #         src_mac=''
        #     event_to_send_to_es['LOCAL_MAC']   = src_mac

        # if dest_mac:
        #     event_to_send_to_es['LOCAL_MAC']    = dest_mac
        # else:
        #     if not dip_is_empty:
        #         dest_mac = get_mac_from_redis(dest_address)
        #         if not dest_mac:
        #             dest_mac=''
        #     else:
        #         dest_mac=''
        #     event_to_send_to_es['REMOTE_MAC']   = dest_mac

        #commented ASK
        # event_to_send_to_es['message_type']  = "deny"
        event_to_send_to_es['classification']  = "deny"
        #Create Elasticsearch document
        es_document = {
                        '_index': 'parque-logs',
                        '_type': doc_type,
                        '_source':event_to_send_to_es

        }
    #returning data for saving
    # return es_document
    if (doc_type not in 'email') and (doc_type not in 'firewall'):
        if not src_mac:
            if not sip_is_empty:
                src_mac = get_mac_from_redis(src_address)
                if src_mac is None:
                    src_mac = ""
            else:
                src_mac=''
        if not dest_mac:   
            if not dip_is_empty:
                dest_mac = get_mac_from_redis(dest_address)
                if dest_mac is None:
                    dest_mac = ""
            else:
                dest_mac=''
        
        # try:
        #     common_event_name         = re.findall('CommonEventName=\"(.*?)\"', raw_fortigate_log)[0]#TODO: handle missing values/errors    
        # except:
        #     common_event_name = ""

        #Create dictionary to store the anomaly information        
        siem_incident = dict.fromkeys(['smac', 'dmac', 'sport', 'dport', 'bandwidth', 'time_seen', 'desc', 'category', 'anomaly_type', 'anomaly_id', 'score', 'anomaly_flag'])  
        siem_incident['smac']           = src_mac
        siem_incident['dmac']           = dest_mac
        siem_incident['sport']          = src_port
        siem_incident['dport']          = dest_port
        siem_incident['bandwidth']      = 0
        siem_incident['time_seen']      = log_time
        siem_incident['desc']           = ""
        siem_incident['category']       = "Suspicious"
        siem_incident['anomaly_type']   = 'External Alert'
        siem_incident['anomaly_id']     = anomaly_id
        siem_incident['score']          = common.score['externalAlert']
        siem_incident['anomaly_flag']   = 1
        # siem_incident['raw']   = raw_fortigate_log
        siem_incident['raw']   = full_raw_log
        siem_incident['dip']   = src_address
        siem_incident['sip']   = dest_address
        siem_incident['message_type']   = "deny"
        siem_incident['message_subtype']   = "access_denied"
        # siem_incident['event_name']   = common_event_name    
        #Create Elasticsearch document
        es_document_siem_incident = {
                                    '_index'    : 'network_anomalies',
                                    '_type'     : 'network_anomalies',
                                    '_source'   : siem_incident
        }

        #Save  es_document_siem_incident  Also send the data above to be saved into a SQLite database
        #sqlite_network_anomalies.add_to_sqlite_database(siem_incident)
    #################################### END ################################
    #UPDATE to save all except vpn logs
    #time_now = time.time()   

    # if doc_type in 'firewall': 
    #     if sip_is_empty:
    #         src_address='0.0.0.0'
    #     if dip_is_empty:
    #         dest_address='0.0.0.0'   
    #     realtime_log = {k:v for k,v in event_to_send_to_es.items() if k != "raw_message"} #instead of "appendData.items" used "event_to_send_to_es.items"
    #     # Remove raw logs from, event_to_send_to_es and SAVE to redis 
    #     if 'raw' in event_to_send_to_es : del event_to_send_to_es['raw']
    #     r.lpush('publicAttackRealtime', json.dumps(realtime_log))
    #     # for non repeat mode
    #     r.lpush("publicAttackRealtimeQueue", json.dumps(realtime_log))

    #     #Saving to Elasticsearch
    #     elastic_search_device_documents.append(es_document)        
    #     #Check if the event needs to be saved as a SIEM incidents
    #     #locals() provides the data processed in this codes. EX- eventid_msgmap, realtime_log, es_document, event_to_send_to_es.
    #     #if doc_type is not email or firewall "es_document_siem_incident" will also available in locals().
    #     if 'es_document_siem_incident' in locals(): 
    #         # logger_t.debug('Saving SIEM incident')
    #         elastic_search_device_documents.append(es_document_siem_incident)
    #         #Send an update of this event as a syslog message also
    #         try:
    #             common.syslogMessage("WARNING", "time:"+str(datetime.utcnow()) + " id:" + str(anomaly_id) + " smac:"+str(src_mac) + " dmac:"+str(dest_mac) + " sport:"+str(src_port) + " dport:"+str(dest_port) + " category:Suspicious" + " anomaly_type:"+str(siem_incident['anomaly_type']) + " score:"+str(siem_incident['score']) )
    #         except Exception as err:
    #             logger_t.error(err)
    #             logger_t.error(str(traceback.format_exc()))
    #             logger_t.error("An error occured here - TODO: details are required")
    #     else:
    #         print('Not saving SIEM incident.')
    #         pass
    #         # logger_t.debug('Not saving SIEM incident.')

    return es_document

#===========
def check_ad_events_have_anaomalies(events_with_ID_4768, events_with_ID_4769, events_with_ID_4771, events_with_ID_4776):
    global global_device_logs_count
    global start_time
    global time_of_login_users_already_seen
    global user_machine_anomaly_pairs_seen

    #Before checking for the events for anomalies, check to keep track
    #of number of successuful logins per user.
    for each_event in events_with_ID_4768:
        users_and_total_number_of_successful_logins[each_event['Username']] += 1
    for each_event in events_with_ID_4769:    
        users_and_total_number_of_successful_logins[each_event['Username']] += 1
    
    #3.1 Checking events with event ID 4768 for anomalies
    # print('&&&&&&&&&&&&&&&',events_with_ID_4768)
    time_anomalies = anomaly_check.analyze_for_time_anomalies(events_with_ID_4768)

    #3.2 Checking events with event ID 4769 for anomalies
    machine_anomalies   = anomaly_check.analyze_for_machine_anomalies(events_with_ID_4769)

    
    #3.3 Checking events with event ID 4771 and 4776 for anomalies
    all_login_failures  = []
    all_login_failures.extend(events_with_ID_4771)
    all_login_failures.extend(events_with_ID_4776)
    login_failure_anomalies  = None
    try :
    
        login_failure_anomalies = anomaly_check.analyze_for_login_failures(all_login_failures)
    except :
        pass

 
    #3.4 Checking for peer user login anomalies
    #TODO: Peer user needs to be worked on
    #peer_user_login_anomalies = anomaly_check.analyze_peer_user_login_anomalies(events_with_ID_4769)
    #Consolidate all the anomalies into a single list
    
    # logger_t.debug(concat_to_string('set - time of login: ', time_of_login_users_already_seen))
    # logger_t.debug(concat_to_string('set - machine of login: ', user_machine_anomaly_pairs_seen))
    
    if time_anomalies:
        for each_anomaly in time_anomalies:
            if each_anomaly['_source']['Username'] not in time_of_login_users_already_seen:               
                time_of_login_users_already_seen.add(each_anomaly['_source']['Username'])              
                ad_anomalies_to_save_to_es.append(each_anomaly)               
            else:               
                pass
                # logger_t.debug('Duplicate time of login anomaly elimination - ignoring anomaly.')

    if machine_anomalies:
        for each_anomaly in machine_anomalies: 
            if (each_anomaly['_source']['Username'],each_anomaly['_source']['Machine']) not in user_machine_anomaly_pairs_seen:
                user_machine_anomaly_pairs_seen.add((each_anomaly['_source']['Username'], each_anomaly['_source']['Machine']))
                ad_anomalies_to_save_to_es.append(each_anomaly)
            else:
                pass
                # logger_t.debug('Duplicate user-machine anomaly elimination - ignoring anomaly.')
    if login_failure_anomalies:
        ad_anomalies_to_save_to_es.extend(login_failure_anomalies)
    # print('7777777777777777777777777777',ad_anomalies_to_save_to_es)
    
    #TODO: Peer user login anomalies need to be worked on 
    #if peer_user_login_anomalies:
    #    ad_anomalies_to_save_to_es.extend(peer_user_login_anomalies)
    
    
    #The code below should not run here - Indexing to Elasticsearch should only be done after a preset time interval
    #This is because this code runs for a single event, and if an anomaly is found, only that anomaly will be 
    #written to Elasticsearch. If this is done multiple times, it will be the same as running multiple Elasticsearch
    #write operations without using the bulk operation, which will impact Elasticsearch's performance. To handle this, we use a global
    #list that will hold all user anomalies for a preset time interval, and once the time interval has elapsed, they will
    #all be written to Elasticsearch using a single bulk write operation. Once the anomalies have been written, the list
    #will be deleted and a new list will be created to hold the next batch of anomalies.
    #TODO: This code needs to be refactored - leaving most of it this way for now because of time constraints
    """
    #Finally write the anomalies to Elasticsearch
    if(ad_anomalies_to_save_to_es):
        for each in ad_anomalies_to_save_to_es:
        helpers.bulk(es, ad_anomalies_to_save_to_es) #TODO: Uncomment this once testing is done
    """


#for extracting  ADlogs and deny logs 
def process_last_logs_from_logaritham(raw_logaritham_log,source_ip,syslog_hostname):
    global start_time
    global duplicate_elimination_time
    global anomaly_retention_period
    global time_of_login_users_already_seen
    global user_machine_anomaly_pairs_seen
    
    # Find acitve directory event form  raw events 
    try:
        ad_events   = re.search('<Event.*<\/Event>', raw_logaritham_log)
    except:
        ad_events =""
        pass  

    #AD events Lists 
    events_with_ID_4768             = []
    events_with_ID_4769             = []
    events_with_ID_4771             = []
    events_with_ID_4776             = []
   
    if ad_events and ad_log_source == "network":
        #pass
        
        #This section of code is bad. It needs to be optimized. Doing it like this
        #because of lack of time.    
        #if '4768' in ad_events.group(0):
        #    time.sleep(5) 
        #exit()

        ad_raw_logs= ad_events.group(0)
        #time.sleep(5)
        events_with_ID_4768, events_with_ID_4769, events_with_ID_4771, events_with_ID_4776 = logaritham_parser.parse_and_separate_raw_ad_logs(ad_raw_logs)
    
        sqlite_user_login_summaries.write_to_sqlite(events_with_ID_4769)   
        #logger_ad_writer.error(ad_raw_logs)
        
        check_ad_events_have_anaomalies(events_with_ID_4768, events_with_ID_4769, events_with_ID_4771, events_with_ID_4776)        
        sqlite_active_directory.save_log_data(events_with_ID_4768, events_with_ID_4769,events_with_ID_4771, events_with_ID_4776)
        if len(ad_logs_query_buffer) > 100:
            save_raw_logs_to_database()
         
    else:
        # If it is not AD Logs then parsing the data.
        try:
            external_fortigate_parser([raw_logaritham_log])
            # process_device_log(raw_logaritham_log,source_ip,syslog_hostname)
        except Exception as err:
            logger_t.error(err)
            logger_t.error(raw_logaritham_log)
            logger_t.error(str(traceback.format_exc()))
    #================
    time_now = time.time()   
    # if time_now - start_time > seconds_to_wait:     
    obj_vpnlogparsing.cachedSettings()

    #Create a list that will hold all the documents that need to be indexed into Elasticsearch
    #This list will hold SIEM related documents as well as Active Directory
    final_elasticsearch_document_list = []     
    #For Active Directory:
    # logger_t.debug("Writing to Active Directory")
    
    ##################################    AD_anomaly_detection ( ad logs & user anomalies) #################################       
    #Add the Active Directory anomalies to the final list of anomalies 
    #only if time passed since last duplication elimination is 60 minutes
    if time_now - duplicate_elimination_time >= anomaly_retention_period:
        # logger_t.debug("____________________________________ INSIDE AD ANOMALY SECTION __________________________________")
        #Check if any anomalies need to be removed from ad_anomalies_to_save_to_es
        #These anomalies are being removed because the users have been identified
        #as potential service accounts.
        for each_anomaly in ad_anomalies_to_save_to_es:
            # logger_t.debug(str(each_anomaly))
            #exit()
            if users_and_total_number_of_successful_logins[each_anomaly['_source']['Username']] > user_service_accounts_login_difference:
                #print "_________________________________________ Removing anomaly - ", each_anomaly
                ad_anomalies_to_save_to_es.remove(each_anomaly)
            else: #TODO: REmove the entire else block once done testing
                pass
                # logger_t.debug(concat_to_string('----------------------- did not remove user:  ', each_anomaly['_source']['Username'], users_and_total_number_of_successful_logins[each_anomaly['_source']['Username']]))
                
        final_elasticsearch_document_list.extend(ad_anomalies_to_save_to_es)        
        #print ('_----------------------------- FINAL AD LOGS -----------------------------------------------------')
        #print json.dumps(ad_anomalies_to_save_to_es, indent=4) #TODO: Remove when done testing
        #Delete the contents of ad_anomalies_to_save_to_es,time_of_login_users_already_seen,user_machine_anomaly_pairs_seen  for the next run
        # logger_t.debug('Deleting bulk Active Directory list')
        del ad_anomalies_to_save_to_es[:]
        time_of_login_users_already_seen.clear()
        user_machine_anomaly_pairs_seen.clear()
        
        #Finally reset the counter used for duplicate elimination of anomalies
        duplicate_elimination_time = time.time()
        # logger_t.debug('The new time is ' + str(duplicate_elimination_time))
    else:
        pass
        # logger_t.debug('AD duplicate time interval not up')
    #For SIEM:
    
    
    #writing to SqlLite 
    for each in final_elasticsearch_document_list:
        # logger_t.debug(str(each))
        try:            
            sqlite_user_anomalies.add_to_sqlite_database(each['_source'])               
        except Exception as err:
            logger_t.error(err)
            logger_t.error(str(traceback.format_exc()))
            pass                        
    #Add the SIEM anomalies to the final list of anomalies     
    # logger_t.debug("Writing all anomalies to Elasticsearch")     
    #Finally delete the final list of all anomalies
    # logger_t.debug('Deleting final list of anomalies')
    del final_elasticsearch_document_list[:]
    ######################################################  AD_anomaly_detection END ########################
        
        
    ########################### DEVICE LOGS SECTION ##########################################################
    #Use Redis' pipeline to bulk write all the events to the Redis DB
    # logger_t.debug("Writing to Redis")
    r.ltrim("publicAttackRealtime", 0, 9999)
    r.ltrim("publicAttackRealtimeQueue", 0, 9999)
    r.execute()
    #Write to redis to showcase on liveshadow
    r.hset('statistics', 'attackCount', int(len(elastic_search_device_documents)))
    r.hset('statistics', 'attackCountUpdatedTime', datetime.now().strftime('%s') )

    r.hset('statistics', os.path.basename(__file__), datetime.now().strftime('%s'))
    r.hset('statistics', 'syslogLastUpdatedTime', int(time.time()))
    
    #Then delete the contents of elastic_search_device_documents for the next run
    # logger_t.debug('Deleting bulk SIEM elasticsearch logs list')
    del elastic_search_device_documents[:]
    ########################### DEVICE LOGS SECTION END  ########################################################
    
    #Finally reset the start time - the next write will happen 'seconds_to_wait' seconds after the new start_time
    start_time = time.time()

# else:
#     #print 'waiting...'
#     pass            

#====================        
# Logs are passing as a list to this Function, from here processing is starting for AD Logs
# Checking if it is a AD log format the processing else parsing the data
# def get_raw_logs_from_from_redis(raw_logaritham_log,source_ip,syslog_hostname):
def get_raw_logs_from_from_redis(raw_logaritham_log_list):
    # print('##############',type(raw_logaritham_log_list))
    source_ip = ''
    syslog_hostname = ''
    for  raw_logaritham_log in raw_logaritham_log_list:
        try:
            ad_events   = re.search('<Event.*<\/Event>', raw_logaritham_log)
        except:
            ad_events =""
            pass
        if ad_events:
            process_last_logs_from_logaritham(raw_logaritham_log,source_ip,syslog_hostname)
        else:
            external_fortigate_parser([raw_logaritham_log])

# Read all  the 514 logs from redis
# def get_raw_logs_from_from_redis(raw_logaritham_log,source_ip,syslog_hostname):
#Additionally added as separate code for saving.earlier it is get_raw_logs_from_from_redis
def save_raw_logs_to_database():    
    print('AD log countsss***************',len(ad_logs_query_buffer))
    global ad_log_source
    global log_source_ip_lst

    ad_log_source = r.hget('settingsGeneral', 'activeDirectoryLogSource')
        
    try:
        sqlite_active_directory.execute_query_buffer()
    except Exception as ex: 
        logger_t.error(ex)
        logger_t.error(str(traceback.format_exc()))
        with open("a_exception.txt", 'a+') as myfile:
            myfile.write(str(ex))

    try:          
        sqlite_user_login_summaries.execute_query_buffer()
    except Exception as ex: 
        logger_t.error(ex)
        logger_t.error(str(traceback.format_exc()))
        with open("a_exception.txt", 'a+') as myfile:
            myfile.write(str(ex))
    