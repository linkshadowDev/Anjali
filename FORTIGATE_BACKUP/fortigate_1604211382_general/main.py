import os
import sys
import time
import requests
import json
import dateutil
from datetime import datetime, timedelta,date , tzinfo
import uuid
from collections import Counter
from datetime import datetime, timedelta,date
from dateutil.parser import parse
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import pytz
sys.path.append('/opt/linkprocess/')
from module.lib.services import Services as LSServices

# reload(sys)
# sys.setdefaultencoding('utf8')

sys.path.append('/opt/linkshadow/dashboard/leo/')

import config
import ls_common
try:
    from includes.share.utils import LSHashing
    LSHashing_enabled = 1
except:
    LSHashing_enabled = 0

# all logs for rule builder/ usecase builder will be sent to this redis queue 
rule_builder_queue_name = 'integrates*'

dirname, filename = os.path.split(os.path.abspath(__file__))
# import log_service
sys.path.append(dirname)
import fortigate_api

redisClient = LSServices.get_redis_client()


verifySsl = True
if redisClient.hget('settingsGeneral','verifySslCertificate') == '0':
    verifySsl = False

def read_file(path):
    file = open(path, "r")
    data = file.read()
    file.close()
    return data

def read_json(path):
    return json.loads(read_file(path))

def get_settings_data():
    settings_file = str(dirname + '/settings.json')
    settings_data = read_json(settings_file) 
    return settings_data
def get_blockedIps_data():
    settings_file = str(dirname + '/blockedIps.json')
    settings_data = read_json(settings_file) 
    return settings_data
def get_config_data():
    settings_file = str(dirname + '/config.json')
    settings_data = read_json(settings_file) 
    return settings_data

def get_stats_data():
    settings_file = str(dirname + '/stats.json')
    settings_data = read_json(settings_file) 
    return settings_data

def last_runtime():
    config_data = get_stats_data()
    last_runtime =  config_data['lastCronRuntime']
    UTC_OFFSET_TIMEDELTA = datetime.utcnow() - datetime.now()
    try:
        last_runtime = str(dateutil.parser.parse(last_runtime)+UTC_OFFSET_TIMEDELTA)
    except:
        last_runtime = ''
    return last_runtime


def write_file(path, data):
   file = open(path, "w+")
   file.write(str(data))
   file.close()


def write_statistics(log_type_,last_runtime_):
    configPath   = str(dirname + '/stats.json')
    config_data_ = json.loads(read_file(configPath))
    if not config_data_.has_key('statistics'):
        config_data_['statistics'] = {}

    config_data_['statistics'][log_type_]=last_runtime_
    write_file(configPath, json.dumps(config_data_))

PLUGIN_NAME = get_config_data()['id']
"""
Save custom settings data.
"""
def saveCustomSettings(data):
    now           = datetime.now().strftime('%s')
    data['epoch'] = now
    settings      = get_settings_data()

    if data.get('uid'):
        # edit data
        for r in range(len(settings)):
            if 'uid' in settings[r] and settings[r]['uid'] == data.get('uid'):
                settings[r] = data
    else:
        # create data
        data['uid'] = now
        if isinstance(settings, list):
            settings.append(data)
        else:
            settings = [data]
    write_file(str(dirname + '/settings.json'),json.dumps(settings))
    res = {'message': 'Success', 'data':settings}
    return res

"""
Delete corresponding machine in settings.
"""
def deleteSettingsold(data):

    settings = get_settings_data()
    for r in range(len(settings)):
        if 'uid' in settings[r] and settings[r]['uid'] == data.get('uid'):
            index = r
            break
    del settings[index]

    write_file(str(dirname + '/settings.json'),json.dumps(settings))
    return {'message': 'Success', 'data':settings}
    
def deleteSettings(data):
    settings  = get_settings_data()
    del_index = None
    for index, item in enumerate(settings):
        if item.get('uid') == data['uid']:
            del_index = index
            break

    if del_index >= 0:
        del settings[del_index]

    write_file(str(dirname + '/settings.json'), json.dumps(settings))
    return {'message': 'Success', 'data':settings}


#this function will be called before main running main function
def test_connection_before_run():
    #codeforsystemalert = an integer . current epoch time prefed (hardcode)
    print ("Testing connection before run")
    response = test_connection()
    pluginName = get_config_data()['pluginName']
    if response:
        if response.get('status', '') == '0':
            data = {
                "alertType": "plugin",
                "code": "codeforsystemalert",
                "name": "Fortigate authentication failed",
                "desc": response.get('message','').replace("'",'"'),
                "label": "Fortigate authentication failed",
                "usage": "",
                "showBadge": 1,
                "toEmail": 1,
                "additionalFields": {
                    "PluginId": pluginName,
                },
                "lastUpdatedTime": datetime.now().strftime("%s")
            }
            print ('testing connections',data)
            ls_common.insertSystemAlerts(data)

"""
Check all credentials are valid.
"""

def testConnection(credentials):

    if credentials.get('fortigateType')=='usrnamePass':
        session       = requests.session()
        try:
            response      = session.post('https://' + str(credentials.get('ipaddress')) + '/logincheck?username='+str(credentials.get('username'))+'&secretkey='+str(credentials.get('password'))+'&ajax=1',headers={'Content-Type': 'application/json'},verify=False, timeout=10)       
        except:
            response = None
        
        if response is not None:
            vdom_response = session.get('https://'+str(credentials.get('ipaddress'))+'/api/v2/cmdb/system/vdom',verify=False, timeout=10)
        else:
            return {'status': '0','message':str(response.content)}
        
        if vdom_response.status_code==200:
            return {'status': '1'} 
        else:
            return {'status': '0','message':str(vdom_response.content)}
    elif credentials.get('fortigateType')=='apiKey':
        try:
            response  =  requests.get('https://' +str(credentials.get('ipaddress')) + '/api/v2/cmdb/system/vdom?&access_token='+str(credentials.get('apikey')),headers={'Content-Type': 'application/json'},verify=False, timeout=10)
        except:
            response = None
        if response is None:
            return {'status': '0','message':str(response.content)}
        
        if response.status_code==200:
            return {'status': '1'}
        else:
            return {'status': '0','message':str(response.content)}


"""
Block IP  
"""            

def ipBlock(info):
    firewall_ip_     = info.get('firewallIp')
    firewall_name    = info.get('firewallName')
    group_name       = info.get('addressGroup')
    ip_to_block      = info.get('val')
    vdom             = info.get('vdom')
    anomaly_id       = info.get('anomalyId','')
    anomaly_time     = info.get('anomalyTime','')
    blocked_by       = info.get('userID','')
    destination_path = dirname


    for data in get_settings_data():
        if data['IPAddress']==firewall_ip_ and data['name']==firewall_name :
            settings_data = data
            firewall_ip   = settings_data['IPAddress']
            name          = settings_data['name']
            if settings_data:
            # username='admin'
            # password='L!nkSh@d0w'
            # IPAddress='172.16.88.210'
                auth_type = settings_data['auth_type']
                if auth_type=='usrnamePass':
                    username = settings_data.get('username','')
                    password = settings_data.get('password','')

                    if username!='' and password!='': 
                        device   = fortigate_api.FortiGate(ipaddr=firewall_ip, username=username, password=password,vdom=vdom)
                        payload_ = {'name':str(ip_to_block), 'member': [{'name':str(ip_to_block)}]}
                        ip_block = device.create_address_group_member(group_name, repr(payload_))
                        if ip_block == 200:
                            
                            write_to_blocked_ip_json(firewall_name, firewall_ip, ip_to_block,anomaly_id,anomaly_time,vdom,group_name,blocked_by)
                            return {"status":"success","pluginId":PLUGIN_NAME,"pluginIp":firewall_ip,"ips":ip_to_block,"action":"block_ip"}   
                        elif ip_block == 500:
                            payload  = {'member': [{'name': str(ip_to_block), 'type': 'iprange', 'iprange': str(ip_to_block)+'-'+str(ip_to_block),"start-ip": str(ip_to_block), "end-ip": str(ip_to_block)}],'name': ip_to_block}
                            address_object = device.create_firewall_address(ip_to_block, repr(payload))
                            ip_block = device.create_address_group_member(group_name, repr(payload_))
                            if ip_block == 200:
                                write_to_blocked_ip_json(firewall_name, firewall_ip, ip_to_block,anomaly_id,anomaly_time,vdom,group_name,blocked_by)
                                return {"status": "success", "pluginId": PLUGIN_NAME, "pluginIp": firewall_ip, "ips": ip_to_block, "action": "block_ip"}
                            else:
                                return {"status":"error","message":"User not authorized to perform this operation."}
                        elif ip_block == 424:
                            return {"status": 'exists',"pluginId":PLUGIN_NAME,"pluginIp":firewall_ip,"ips":ip_to_block,"action":"block_ip"}
                        else:
                            return {"status":"error","message":"User not authorized to perform this operation."}

                if auth_type=='apiKey':
                    access_token = settings_data.get('apiKey')
                    payload_ = {'name': str(ip_to_block), 'type': 'iprange', 'iprange': str(ip_to_block)+'-'+str(ip_to_block),"start-ip": str(ip_to_block), "end-ip": str(ip_to_block)}
                    api_url_ = 'https://' + str(firewall_ip) +':443/api/v2/cmdb/firewall/addrgrp/'+group_name+'/member/?access_token='+str(access_token)
                    request  = requests.post(api_url_,verify=False, timeout=10, params='vdom='+vdom,data=repr(payload_),headers={'Content-Type': 'application/json'})
                    
                    if request.status_code == 200:
                        write_to_blocked_ip_json(firewall_name, firewall_ip, ip_to_block,anomaly_id,anomaly_time,vdom,group_name,blocked_by)
                        return {"message":"Success","status":"success","pluginId":PLUGIN_NAME,"pluginIp":firewall_ip,"ips":ip_to_block,"action":"block_ip"}

                    elif request.status_code == 500:

                        api_     = 'https://' + str(firewall_ip) + ':443/api/v2/cmdb/firewall/address/?access_token='+str(access_token)
                        payload_ = {'name': str(ip_to_block), 'type': 'iprange', 'iprange': str(ip_to_block)+'-'+str(ip_to_block),"start-ip": str(ip_to_block), "end-ip": str(ip_to_block)}
                        add_mem  = requests.post(api_,data=repr(payload_),headers={'Content-Type': 'application/json'},verify=False,params='vdom='+vdom,timeout=10,)
                        api_url_ = 'https://' + str(firewall_ip) +':443/api/v2/cmdb/firewall/addrgrp/'+group_name+'/member/?access_token='+str(access_token)
                        request_ = requests.post(api_url_,verify=False, timeout=10, params='vdom='+vdom,data=repr(payload_),headers={'Content-Type': 'application/json'})
                        if request_.status_code == 200:
                            write_to_blocked_ip_json(firewall_name, firewall_ip, ip_to_block,anomaly_id,anomaly_time,vdom,group_name,blocked_by)
                            return {"message":"Success","status": 'success', "pluginId": PLUGIN_NAME, "pluginIp": firewall_ip, "ips": ip_to_block, "action": "block_ip"}
                        elif request_.status_code == 404:
                            req_blk=requests.post(api_url,data=repr(payload),headers={'Content-Type': 'application/json'},verify=False)
                            
                            if req_blk.status_code == 200:
                                write_to_blocked_ip_json(firewall_name, firewall_ip, ip_to_block,anomaly_id,anomaly_time,vdom,group_name,blocked_by)
                                return {"message":"Success","status": "success", "pluginId": PLUGIN_NAME, "pluginIp": firewall_ip, "ips": ip_to_block, "action": "block_ip"}
                            else:
                                return {"status": "error"}
                        elif request_.status_code == 500:
                            return {"status": "exists"}

                    elif request.status_code == 424:
                        return {"status": "exists","message":"already exists"}
                    




def unblock_ip(info):   
    firewall_ip_     = info.get('firewallIp')
    firewall_name    = info.get('firewallName')
    group_name       = info.get('address_group')
    ip_to_unblock    = info.get('val')
    vdom             = info.get('vdom')
    anomaly_id       = info.get('anomalyId','')
    anomaly_time     = info.get('anomalyTime','')
    blocked_by       = info.get('userID','')
    destination_path = dirname
    uid              = info.get('uid','')


    for data in get_settings_data():
        if data['IPAddress']==firewall_ip_ and data['name']==firewall_name :
            settings_data = data
            firewall_ip=settings_data['IPAddress']
            name = settings_data['name']
            if settings_data:
                auth_type = settings_data['auth_type']
                if auth_type=='usrnamePass':
                    username = settings_data.get('username','')
                    password = settings_data.get('password','')
                    if username!='' and password!='':
                        device   = fortigate_api.FortiGate(ipaddr=firewall_ip, username=username, password=password,vdom=vdom)
                        ip_unblock = device.delete_address_group_member(group_name,ip_to_unblock)
                        ip_add_unblock=device.delete_firewall_address(ip_to_unblock)
                        if ip_unblock== 200:
                            write_to_unblocked_ip_json(firewall_name, firewall_ip, ip_to_unblock,anomaly_id,anomaly_time,vdom,group_name,blocked_by,uid)
                            return {"status":"success","pluginId":PLUGIN_NAME,"pluginIp":firewall_ip,"ips":ip_to_unblock,"action":"unblock_ip"}
                        elif ip_unblock==424:
                            return {"status":"success","message":"Already unblocked ip."}
                        else:
                            return {"status":"error","message":"User not authorized to perform this operation."}



                if auth_type=='apiKey':
                    access_token = settings_data.get('apiKey')
                    api_url='https://' + str(firewall_ip) +':443/api/v2/cmdb/firewall/addrgrp/'+group_name+'/member/'+ip_to_unblock+'?access_token='+str(access_token)
                    request=requests.get(api_url,verify=False, timeout=10, params='vdom='+vdom)
                    if request.status_code == 200:
                        result = requests.delete(api_url, verify=False, timeout=10, params='vdom='+vdom).status_code
                        api_='https://' + str(firewall_ip) + ':443/api/v2/cmdb/firewall/address/'+ip_to_unblock+'?access_token='+str(access_token)
                        result_ = requests.delete(api_, verify=False, timeout=10, params='vdom='+vdom).status_code
                        write_to_unblocked_ip_json(firewall_name, firewall_ip, ip_to_unblock,anomaly_id,anomaly_time,vdom,group_name,blocked_by,uid)
                        return {"status":"success","pluginId":PLUGIN_NAME,"pluginIp":firewall_ip,"ips":ip_to_unblock,"action":"unblock_ip"}

                    elif request.status_code == 404:
                        return {"status":"success","message":"Already unblocked ip."}
                    else:
                        return {"status":"error","message":"User not authorized to perform this operation."}

    



def write_to_unblocked_ip_json(plugin_name, firewall_ip_, ip_to_unblock,anomaly_id,anomaly_time,vdom,group_name,blocked_by,uid):
    blocked_data=[]
    if not os.path.exists(dirname+'/blockedIps.json'):
        write_file(dirname+'/blockedIps.json',json.dumps([]))

    with open(dirname+'/blockedIps.json','r') as file_:
       blocked_data = json.loads(file_.read())
    if len(blocked_data)>=1:
        if plugin_name in [i['plugin_name'] for i in blocked_data]:
            for row_ in blocked_data:
                if plugin_name==row_.get('plugin_name'):
                    if row_['ips'].has_key(ip_to_unblock):
                        for index,value in enumerate(row_['ips'][ip_to_unblock]):
                            if value['uid']==uid:
                                row_['ips'][ip_to_unblock].pop(index)
                        if len(row_['ips'][ip_to_unblock])==0:
                            row_['ips'].pop(ip_to_unblock)
                    break
            write_file(dirname+'/blockedIps.json',json.dumps(blocked_data))

    auditLogEvent  = {
                    'Time': datetime.now().strftime('%s'),
                    'EventType': "IP UnBlocked from firewall",
                    'EventDescription': 'User '+str(blocked_by) +' UnBlocked an IP: '+str(ip_to_unblock)+' from firewall: '+str(firewall_ip_)+' with vdom: '+vdom+' and address group: '+group_name+' of Anomaly id: '+str(anomaly_id),
                    'Username': str(blocked_by)}

    try:
        libSqliteLinkShadowLogs.saveDataToLinkShadowLogs(auditLogEvent)
    except:
        pass
"""
Update the blocked.json file data after blocking.
"""

def write_to_blocked_ip_json(plugin_name, firewall_ip_, ip_to_block,anomaly_id,anomaly_time,vdom,group_name,blocked_by):
    blocked_data=[]
    if not os.path.exists(dirname+'/blockedIps.json'):
        write_file(dirname+'/blockedIps.json',json.dumps([]))

    with open(dirname+'/blockedIps.json','r') as file_:
        try:
            blocked_data = json.loads(file_.read())
        except:
            blocked_data = []
    

    if len(blocked_data)>=1:
        if plugin_name in [i['plugin_name'] for i in blocked_data]:
            for row_ in blocked_data:
                if plugin_name==row_.get('plugin_name'):
                    if row_['ips'].has_key(ip_to_block):
                        row_['ips'][ip_to_block].append({ "uid":str(uuid.uuid4()), 
                                                        "anomaly_id": str(anomaly_id),
                                                        "anomaly_time":str(anomaly_time),
                                                        "blocked_time": str(datetime.now().strftime('%s')),
                                                        "vdom": vdom,
                                                        "address_group":group_name,
                                                        "blocked_by": blocked_by})
                    else:
                        row_['ips'][ip_to_block]=[]
                        row_['ips'][ip_to_block].append({ "uid":str(uuid.uuid4()), 
                                                        "anomaly_id": str(anomaly_id),
                                                        "anomaly_time":str(anomaly_time),
                                                        "blocked_time": str(datetime.now().strftime('%s')),
                                                        "vdom": vdom,
                                                        "address_group":group_name,
                                                        "blocked_by": blocked_by})

                    break
        else:
            new_data = {"pluginId":PLUGIN_NAME,"pluginIp":firewall_ip_,"ips":{str(ip_to_block):[{ "uid":str(uuid.uuid4()), 
                                                        "anomaly_id": str(anomaly_id),
                                                        "anomaly_time":str(anomaly_time),
                                                        "blocked_time": str(datetime.now().strftime('%s')),
                                                        "vdom": vdom,
                                                        "address_group":group_name,
                                                        "blocked_by": blocked_by}]},"action":"block_ip","plugin_name":plugin_name}
            blocked_data.append(new_data)
        write_file(dirname+'/blockedIps.json',json.dumps(blocked_data))

    else:
        blocked_data= [{"pluginId":PLUGIN_NAME,"pluginIp":firewall_ip_,"ips":{str(ip_to_block):[{ "uid":str(uuid.uuid4()), 
                                                        "anomaly_id": str(anomaly_id),
                                                        "anomaly_time":str(anomaly_time),
                                                        "blocked_time": str(datetime.now().strftime('%s')),
                                                        "vdom": vdom,
                                                        "address_group":group_name,
                                                        "blocked_by": blocked_by}]},"action":"block_ip","plugin_name":plugin_name}]
        write_file(dirname+'/blockedIps.json',json.dumps(blocked_data))

    auditLogEvent  = {
                        'Time': datetime.now().strftime('%s'),
                        'EventType': "IP Blocked in firewall",
                        'EventDescription': 'User '+str(blocked_by) +' blocked an IP: '+str(ip_to_block)+' in firewall: '+str(firewall_ip_)+' with vdom: '+vdom+' and address group: '+group_name+' of Anomaly id: '+str(anomaly_id),
                        'Username': str(blocked_by)}
    try:
        libSqliteLinkShadowLogs.saveDataToLinkShadowLogs(auditLogEvent)
    except:
        pass

def getvdom(info):
    action         = info.get('action')
    firewall_ip_   = info.get('firewallIp')
    actionip_      = info.get('val')
    firewall_name_ = info.get('firewallName')

    for data in get_settings_data():
        if data['IPAddress']==firewall_ip_ and data['name']==firewall_name_ :
            settings_data = data
            firewall_ip   = settings_data['IPAddress']
            name          = settings_data['name']
            if settings_data:
                auth_type = settings_data['auth_type']
                groupName = settings_data['tagName']
                if auth_type=='usrnamePass':
                    username = settings_data.get('username','')
                    password = settings_data.get('password','')
                    if username!='' and password!='': 
                        session       = requests.session()
                        response      = session.post('https://'+ str(firewall_ip) + '/logincheck?username='+str(username)+'&secretkey='+str(password)+'&ajax=1',headers={'Content-Type': 'application/json'},verify=False)
                        vdom_response = session.get('https://'+str(firewall_ip)+'/api/v2/cmdb/system/vdom',verify=False)
                        vdom          = [i['name'] for i in vdom_response.json()['results']]
                        session.get('https://'+str(firewall_ip)+'/logout')
                        return vdom
                if auth_type=='apiKey':
                    access_token  = settings_data.get('apiKey')
                    vdom_response = requests.get('https://'+str(firewall_ip) + '/api/v2/cmdb/system/vdom?access_token='+str(access_token),headers={'Content-Type': 'application/json'},verify=False)
                    vdom          = [i['name'] for i in vdom_response.json()['results']]
                    requests.get('https://'+str(firewall_ip)+'/logout?access_token='+str(access_token),verify=False)
                    return vdom


def getaddressGroups(info):
    action         = info.get('action')
    firewall_ip_   = info.get('firewallIp')
    actionip_      = info.get('val')
    firewall_name_ = info.get('firewallName')
    vdom           = info.get('vdom')

    for data in get_settings_data():
        if data['IPAddress']==firewall_ip_ and data['name']==firewall_name_ :
            settings_data = data
            firewall_ip   = settings_data['IPAddress']
            name          = settings_data['name']
            if settings_data:
                auth_type = settings_data['auth_type']
                groupName = settings_data['tagName']
                if auth_type=='usrnamePass':
                    username = settings_data.get('username','')
                    password = settings_data.get('password','')
                    if username!='' and password!='': 
                        session       = requests.session()
                        response      = session.post('https://'+ str(firewall_ip) + '/logincheck?username='+str(username)+'&secretkey='+str(password)+'&ajax=1',headers={'Content-Type': 'application/json'},verify=False)
                        vdom_response = session.get('https://'+str(firewall_ip)+'/api/v2/cmdb/firewall/addrgrp')
                        address_groups          = [i['name'] for i in vdom_response.json()['results']]
                        session.get('https://'+str(firewall_ip)+'/logout',verify=False)
                        return address_groups
                if auth_type=='apiKey':
                    access_token   = settings_data.get('apiKey')
                    response       = requests.get('https://'+str(firewall_ip) + '/api/v2/cmdb/firewall/addrgrp?access_token='+str(access_token),headers={'Content-Type': 'application/json'},verify=False)
                    address_groups = [i['name'] for i in response.json()['results']]
                    requests.get('https://'+str(firewall_ip)+'/logout?access_token='+str(access_token),verify=False)
                    return address_groups



def firewallAction(info):
    action      = info.get('actionType')
    firewall_ip = info.get('pluginIp')
    actionip_   = info.get('val')
    plugin_name = info.get('pluginName')
    for data in get_settings_data():
        if data['IPAddress']==firewall_ip and data['name']==plugin_name :
            settings_data = data
            firewall_ip   = settings_data['IPAddress']
            name          = settings_data['name']
            if settings_data:
                auth_type = settings_data['auth_type']
                groupName = settings_data['tagName']
                if auth_type=='usrnamePass':
                    username = settings_data.get('username','')
                    password = settings_data.get('password','')
                    if username!='' and password!='': 
                        device = fortigate_api.FortiGate(ipaddr=firewall_ip, username=username, password=password)                        
                        if action=='block_ip':
                            response = ipBlock(device,firewall_ip,actionip_,groupName,plugin_name)
                            return response
                        if action=='unblock_ip':
                            response=unblock_ip(device,firewall_ip,actionip_,groupName,plugin_name)
                            return response

                if auth_type=='apiKey':
                    access_token = settings_data.get('apiKey')
                    if action=='block_ip':
                        payload = {'name': str(actionip_), 'type': 'iprange', 'iprange': str(actionip_)+'-'+str(actionip_),"start-ip": str(actionip_), "end-ip": str(actionip_)}
                        api_url = 'https://' + str(firewall_ip) + ':443/api/v2/cmdb/firewall/addrgrp/'+groupName+'/member/? &access_token='+str(access_token)
                        req     = requests.post(api_url,data=repr(payload),headers={'Content-Type': 'application/json'},verify=False)

                        if req.status_code == 200:
                            write_to_blocked_ip_json(plugin_name, firewall_ip, actionip_)
                            return {"status":"success","pluginId":PLUGIN_NAME,"pluginIp":firewall_ip,"ips":actionip_,"action":"block_ip"}
                        elif req.status_code == 500:
                            api_     = 'https://' + str(firewall_ip) + ':443/api/v2/cmdb/firewall/address/?&access_token='+str(access_token)
                            payload_ = {'name': str(actionip_), 'type': 'iprange', 'iprange': str(actionip_)+'-'+str(actionip_),"start-ip": str(actionip_), "end-ip": str(actionip_)}
                            add_mem  = requests.post(api_,data=repr(payload_),headers={'Content-Type': 'application/json'},verify=False)
                            api_url_ = 'https://' + str(firewall_ip) +':443/api/v2/cmdb/firewall/addrgrp/'+groupName+'/member/'+actionip_+'? &access_token='+str(access_token)
                            request  = requests.get(api_url_,verify=False, timeout=10, params='vdom=root')
                            if request.status_code == 200:
                                write_to_blocked_ip_json(plugin_name, firewall_ip, actionip_)
                                return {"status": 'exists', "pluginId": PLUGIN_NAME, "pluginIp": firewall_ip, "ips": actionip_, "action": "block_ip"}
                            elif request.status_code == 404:
                                req_blk=requests.post(api_url,data=repr(payload),headers={'Content-Type': 'application/json'},verify=False)
                                if req_blk.status_code == 200:
                                    write_to_blocked_ip_json(plugin_name, firewall_ip, actionip_)
                                    return {"status": "success", "pluginId": PLUGIN_NAME, "pluginIp": firewall_ip, "ips": actionip_, "action": "block_ip"}
                                else:
                                    return {"status": "error"}
        

                    if action=='unblock_ip':
                        api_url = 'https://' + str(firewall_ip) + ':443/api/v2/cmdb/firewall/addrgrp/'+groupName+'/member/'+actionip_+'? &access_token='+str(access_token)
                        request = requests.get(api_url,verify=False, timeout=10, params='vdom=root')
                        if request.status_code == 200:
                            result  = requests.delete(api_url, verify=False, timeout=10, params='vdom=root').status_code
                            write_to_unblocked_ip_json(plugin_name, actionip_)
                            api_    = 'https://' + str(firewall_ip) + ':443/api/v2/cmdb/firewall/address/'+actionip_+'? &access_token='+str(access_token)
                            result_ = requests.delete(api_, verify=False, timeout=10, params='vdom=root').status_code
                            return {"status":"success","pluginId":PLUGIN_NAME,"pluginIp":firewall_ip,"ips":actionip_,"action":"unblock_ip"}
                        
                        elif request.status_code == 404:
                            write_to_unblocked_ip_json(plugin_name, actionip_)
                            return {"status":"success","message":"Already unblocked ip."}
                        else:
                            return {"status":"error","message":"User not authorized to perform this operation."}





def get_vpn_logs(session,fortigate_host,fortigate_user,fortigate_pass):
   
    try:
        response = session.post('https://' + str(fortigate_host) + '/logincheck?username='+str(fortigate_user)+'&secretkey='+str(fortigate_pass)+'&ajax=1',headers={'Content-Type': 'application/json'},verify=False, timeout=10)       
        
    except:
        response = None
    
    if response.status_code == 200:
        
        
        sincelasthour = str((datetime.utcnow().replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal())) - timedelta(days=1)).split(".")[0]
        
        log_filter_timeepoch = int(dateutil.parser.parse(sincelasthour).strftime("%s"))*1000
        
        vpn_response = session.get('https://'+str(fortigate_host)+'/api/v2/log/disk/event/vpn?start=0&rows=500&filter=subtype=="vpn"&filter=_metadata.timestamp>='+str(log_filter_timeepoch)+'&extra=country_id&extra=reverse_lookup&serial_no=FGVMEV4YAW6TDX58&vdom=root',verify=False, timeout=10)
        # print(vpn_response)
        vpn_data = json.loads(vpn_response.content)['results']
        fortigate_parse_vpn_logs(vpn_data)


EVENT_KEYS = ["source_ip","source_port","cookies","vd","result","locip","xauthuser","advpnsc","assignip","tz","xauthgroup","locport","_metadata","init","role","logdesc","msg","type","useralt","status","eventtime","user","event_date","group","outintf","stage","level","logid","subtype","mode","action","dir","vpntunnel",'raw_message',"time","timeepoch"]

def fortigate_parse_vpn_logs(data):
    
    event_parq_list =[]
    if len(data)>= 1:
        for event_data in data:
            dict_data ={} 
            dict_data['raw_message'] = json.dumps(event_data)
            dict_data["cookies"] = str(event_data.get("cookies")) if "cookies" in event_data else ''
            dict_data["vd"] = str(event_data.get("vd")) if "vd" in event_data else ''
            dict_data["result"] = str(event_data.get("result")) if "result" in event_data else ''
            dict_data["locip"] = str(event_data.get("locip")) if "locip" in event_data else ''
            dict_data["xauthuser"] = str(event_data.get("xauthuser")) if "xauthuser" in event_data else ''
            dict_data["advpnsc"] = str(event_data.get("advpnsc")) if "advpnsc" in event_data else ''
            dict_data["assignip"] = str(event_data.get("assignip")) if "assignip" in event_data else ''
            dict_data["tz"] = str(event_data.get("tz")) if "tz" in event_data else ''
            dict_data["xauthgroup"] = str(event_data.get("xauthgroup")) if "xauthgroup" in event_data else ''
            dict_data["source_port"] = str(event_data.get("remport")) if "remport" in event_data else ''
            dict_data["source_ip"] = str(event_data.get("remip")) if "remip" in event_data else ''
            dict_data["locport"] = str(event_data.get("locport")) if "locport" in event_data else ''
            dict_data["_metadata"] = json.dumps(event_data.get("_metadata")) if "_metadata" in event_data else ''
            dict_data["init"] = str(event_data.get("init")) if "init" in event_data else ''
            dict_data["role"] = str(event_data.get("role")) if "role"  in event_data else ''
            dict_data["logdesc"] = str(event_data.get("logdesc")) if "logdesc" in event_data else ''
            dict_data["msg"] = str(event_data.get("msg")) if "msg" in event_data else ''
            dict_data["type"] = str(event_data.get("type")) if "type" in event_data else ''
            dict_data["useralt"] = str(event_data.get("useralt")) if "useralt" in event_data else ''
            dict_data["status"] = str(event_data.get("status")) if "status" in event_data else ''
            dict_data["eventtime"] = int(event_data.get("eventtime")/1000000000) if "eventtime" in event_data else ''
            dict_data["user"] = str(event_data.get("user")) if "user" in event_data else ''
            dict_data["event_date"] = str(event_data.get("date")) if "date" in event_data else ''
            dict_data["group"] = str(event_data.get("group")) if "group" in event_data else ''
            dict_data["outintf"] = str(event_data.get("outintf")) if "outintf" in event_data else ''
            dict_data["stage"] =str(event_data.get("stage")) if "stage" in event_data else ''
            dict_data["level"] =str(event_data.get("level")) if "level" in event_data else ''
            dict_data["logid"] = str(event_data.get("logid")) if "logid" in event_data else ''
            dict_data["subtype"] = str(event_data.get("subtype")) if "subtype" in event_data else ''
            dict_data["mode"] = str(event_data.get("mode")) if "mode" in event_data else ''
            dict_data["action"] = str(event_data.get("action")) if "action" in event_data else ''
            dict_data["dir"] = str(event_data.get("dir")) if "dir" in event_data else ''
            dict_data["vpntunnel"] = str(event_data.get("vpntunnel")) if "vpntunnel" in event_data else ''
            dict_data["time"] = int(dateutil.parser.parse(event_data.get("time")).strftime("%s")) if "time" in event_data else ''
            dict_data["timeepoch"] = int(dict_data.get("eventtime")) if "eventtime" in event_data else ''
            
            # for rule builder
            if LSHashing_enabled:
                try:
                    log_hash = LSHashing.generate_hash(json.dumps(dict_data),"FORTIGATE")
                except:
                    log_hash = ''
            else:
                log_hash = ''

            dict_data['ls_uid']    = log_hash 

            event_parq_list.append(dict_data)

            #----------------------------#
            #execution log to rulebuilder
            #----------------------------#
            redis_queue_data = {"_log_type":"fortigate_detection_logs","values":dict_data}
            # print redis_queue_data
            
            redisClient.publish(rule_builder_queue_name,json.dumps(redis_queue_data))
    
        fortigate_detection_logs_parquet(event_parq_list)

def fortigate_detection_logs_parquet(formatted_datalist):
    table_list =[]
    for dic in formatted_datalist:

        keys_dict = {i:dic[i] for i in EVENT_KEYS}

        date = datetime.fromtimestamp(dic['timeepoch']).strftime('%d-%m-%Y')
        log_hour = datetime.fromtimestamp(dic['timeepoch']).strftime('%H')

        keys_dict.update({"date":date,"log_hour":log_hour})
        table_list.append(keys_dict)

    fieldTypeMappingParquet = {"source_ip":pa.string(),"source_port":pa.string(),"cookies":pa.string(),"vd":pa.string(),"result":pa.string(),"locip":pa.string(),"xauthuser":pa.string(),"advpnsc":pa.string(),"assignip":pa.string(),"tz":pa.string(),"xauthgroup":pa.string(),"locport":pa.string(),"_metadata":pa.string(),"init":pa.string(),"role":pa.string(),"logdesc":pa.string(),"msg":pa.string(),"type":pa.string(),"useralt":pa.string(),"status":pa.string(),"eventtime":pa.int64(),"user":pa.string(),"event_date":pa.string(),"group":pa.string(),"outintf":pa.string(),"stage":pa.string(),"level":pa.string(),"logid":pa.string(),"subtype":pa.string(),"mode":pa.string(),"action":pa.string(),"dir":pa.string(),"vpntunnel":pa.string(),'raw_message': pa.string(),'time':pa.int64(),'timeepoch':pa.int64()}
    deviceBasedSchemaDict = pa.schema([(k,fieldTypeMappingParquet[k]) for k in EVENT_KEYS])

    schema = deviceBasedSchemaDict
    schema = schema.append(pa.field("log_hour",pa.string()))
    schema = schema.append(pa.field("date",pa.string()))

    df = pd.DataFrame(data=table_list)

    table = pa.Table.from_pandas(df,schema=schema)
    pq.write_to_dataset(table, root_path="/data/datastore/sqlite3/plugins/"+str(PLUGIN_NAME)+"/fortigate_detection_logs",partition_cols=['date','log_hour'])

def external_fortigate_parser(data):
    syslog_hostname = ""
    # for log_data in data:
    formatData = log_service.process_device_log(data,syslog_hostname)
        

def main():  
    # test_connection_before_run()
    print("hi fortigate")
    settings_data = get_settings_data()
    for settings in settings_data:
        if settings.get('auth_type')=='usrnamePass':
            fortigate_host = settings.get('IPAddress','')
            fortigate_user = settings.get('username','')
            fortigate_pass = settings.get('password','')
            session       = requests.session()
            # get_vpn_logs(session,fortigate_host,fortigate_user,fortigate_pass)

    raw_fortigate_log = [
        '''<189>date=2022-12-20 time=01:01:04 devname="FortiGate-501E" devid="FG5H1E5818904239" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" eventtime=1671483664 srcip=172.16.137.211 srcport=56839 srcintf="port11" srcintfrole="lan" dstip=212.129.158.235 dstport=443 dstintf="port1" dstintfrole="wan" poluuid="d523c57a-ee4d-51e8-77b2-09d2658c1855" dstinetsvc="Tencent.Web" sessionid=3975595 proto=6 action="close" policyid=21 policytype="policy" centralnatid=11 service="HTTPS" dstcountry="China" srccountry="Reserved" trandisp="snat" transip=86.98.81.26 transport=56839 duration=2 sentbyte=7193 rcvdbyte=4435 sentpkt=14 rcvdpkt=12 appcat="unscanned"''',


        '''<190>date=2022-12-20 time=01:01:05 devname="FortiGate-501E" devid="FG5H1E5818904239" logid="1059028704" type="utm" subtype="app-ctrl" eventtype="app-ctrl-all" level="information" vd="root" eventtime=1671483665 appid=15895 srcip=172.30.20.85 dstip=213.42.48.50 srcport=55868 dstport=443 srcintf="port11" srcintfrole="lan" dstintf="port5" dstintfrole="dmz" proto=6 service="HTTPS" direction="outgoing" policyid=16 sessionid=3975656 appcat="Network.Service" app="SSL" action="pass" hostname="grp.dubai.gov.ae" incidentserialno=120756137 url="/" msg="Network.Service: SSL," apprisk="elevated"''',
        

        # '''<189>date=2022-12-23 time=22:29:06 devname="TEC_FW_Sec" devid="FG5H1E5818904259" eventtime=1671820146630391198 tz="+0400" logid="0000000020" type="traffic" subtype="forward" level="notice" vd="root" srcip=172.16.132.149 srcport=63368 srcintf="port11" srcintfrole="lan" dstip=52.113.194.132 dstport=443 dstintf="port1" dstintfrole="wan" srccountry="Reserved" dstcountry="United States" dstreputation=5 sessionid=41155 proto=6 action="accept" policyid=127 policytype="security-policy" policyname="Global Outbound" centralnatid=11 service="HTTPS" trandisp="snat" transip=217.165.121.19 transport=37875 duration=128 sentbyte=3722 rcvdbyte=106799 sentpkt=23 rcvdpkt=101 shapingpolicyid=1 shapersentname="MS Teams" shaperdropsentbyte=0 shaperrcvdname="MS Teams" shaperdroprcvdbyte=0 appcat="unscanned" sentdelta=3722 rcvddelta=106799'''
    #     '''<190>date=2022-12-29 time=10:03:25 devname="FortiGate-501E" devid="FG5H1E5818904239" eventtime=1672293806176454042 tz="+0400" logid="1059028704" type="utm" subtype="app-ctrl" eventtype="signature" level="information" vd="root" appid=25903 srcip=172.16.137.160 dstip=34.107.231.16 srcport=50095 dstport=80 srcintf="port11" srcintfrole="lan" dstintf="port1" dstintfrole="wan" proto=6 service="HTTP" direction="outgoing" policyid=127 sessionid=10577782 action="pass" appcat="Mobile" app="Apple.iPhone" hostname="money.dailyhunt.in" incidentserialno=204982948 url="/getvast?clientId=875427950&uniqueId=dc04ee556665425ff466a118cc61a3fc&adId=1023295346&campaignId=1917455673&adPlacement=card-pp1&cap=0&reset=0&billingTypeId=3&orderId=1333274192&forceTracker=&gaid=&gaidOptoutStatus=0&reqTime=1672293805&partnerId=DH_APP&sub" msg="Mobile: Apple.iPhone," apprisk="elevated" rawdataid="1/1" rawdata="Method=GET|User-Agent=Mozilla/5.0 (iPhone; CPU iPhone OS 16_2 like Mac OS X) AppleWebKit/605.1''',
        '''<190>date=2022-12-29 time=09:20:56 devname="FortiGate-501E" devid="FG5H1E5818904239" eventtime=1672291256553551043 tz="+0400" logid="1059028704" type="utm" subtype="app-ctrl" eventtype="signature" level="information" vd="root" appid=15893 srcip=172.16.137.160 dstip=34.107.231.16 srcport=49834 dstport=80 srcintf="port11" srcintfrole="lan" dstintf="port1" dstintfrole="wan" proto=6 service="HTTP" direction="outgoing" policyid=127 sessionid=10451868 action="pass" appcat="Web.Client" app="HTTP.BROWSER" hostname="money.dailyhunt.in" incidentserialno=204861403 url="/openx/ads/index.php?zone=card-p0&udid=371BE604-AEC8-4A19-847E-AFE326D8F825&t=nads&section=news&resolution=375x812&osVersion=16.2&muteState=true&lang=ml&isNightMode=false&isHome=true&groupkey=NewsGroup&format=json&entityType=HASHTAG&entityId=91581308b67fdf" msg="Web.Client: HTTP.BROWSER," apprisk="medium" rawdataid="1/1" rawdata="Method=POST|Request-Content-Type=application/x-www-form-urlencoded; charset\=utf-8|User-A''',
        
    #     '''<189>date=2022-12-20 time=01:01:04 devname="FortiGate-501E" devid="FG5H1E5818904239" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" eventtime=1671483664 srcip=172.16.137.211 srcport=56839 srcintf="port11" srcintfrole="lan" dstip=212.129.158.235 dstport=443 dstintf="port1" dstintfrole="wan" poluuid="d523c57a-ee4d-51e8-77b2-09d2658c1855" dstinetsvc="Tencent.Web" sessionid=3975595 proto=6 action="close" policyid=21 policytype="policy" centralnatid=11 service="HTTPS" dstcountry="China" srccountry="Reserved" trandisp="snat" transip=86.98.81.26 transport=56839 duration=2 sentbyte=7193 rcvdbyte=4435 sentpkt=14 rcvdpkt=12 appcat="unscanned"'''
    ]
    import test_fotigate_parser
    test_fotigate_parser.process_device_log(raw_fortigate_log)
    # external_fortigate_parser(raw_fortigate_log)

if __name__ == "__main__":
    main()
