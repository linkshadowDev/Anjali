import os
import sys
import time
import requests
import json
import dateutil
import uuid
from collections import Counter
from datetime import datetime, timedelta,date
sys.path.append('/opt/linkprocess/')
from module.lib.services import Services as LSServices

reload(sys)
sys.setdefaultencoding('utf8')

sys.path.append('/opt/linkshadow/dashboard/leo/')
import libSqliteLinkShadowLogs
import config

dirname, filename = os.path.split(os.path.abspath(__file__))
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
   
# if __name__ == "__main__":
#     main()