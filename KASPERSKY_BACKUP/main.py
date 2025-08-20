import os
import json
import sys
import pytz
import sqlite3
import time
from datetime import datetime, timedelta,date , tzinfo
import dateutil
from dateutil.parser import parse
import requests
import ipaddress
from base64 import b64encode
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from KlAkOAPI.AdmServer import KlAkAdmServer
from KlAkOAPI.HostGroup import KlAkHostGroup
from KlAkOAPI.ChunkAccessor import KlAkChunkAccessor
from KlAkOAPI.Params import KlAkParams, KlAkArray, paramParams, paramLong
from KlAkOAPI.EventProcessing import KlAkEventProcessing
from KlAkOAPI.EventProcessingFactory import KlAkEventProcessingFactory
from KlAkOAPI.Error import KlAkError, KlAkResponseError
from KlAkOAPI.HostTasks import KlAkHostTasks
from KlAkOAPI.CgwHelper import KlAkCgwHelper
from KlAkOAPI.GatewayConnection import KlAkGatewayConnection    
from KlAkOAPI.NagHstCtl import KlAkNagHstCtl
# to import fucntions from /opt/linkprocess
sys.path.append('/opt/linkprocess/')
from module_v3.lib.services import Services as LSServices
import common_v3
from module_v3.logging.logservice import log_service as logService, log_service_timed as logServiceTimed
#logging service
logger_t = logServiceTimed()
#proxy settings
proxies=common_v3.getProxies()

try:
    from includes.share.utils import LSHashing
    LSHashing_enabled = 1
except:
    LSHashing_enabled = 0
#importing functions from /opt/linkshadow/dashboard/leo/
sys.path.append('/opt/linkshadow/dashboard/leo/')
import ls_common
#setting directory path and file name 
dirname, filename = os.path.split(os.path.abspath(__file__))
sys.path.append(dirname)

# redisclient object creation
redisClient = LSServices.get_redis_client()
# all logs for rule builder/ usecase builder will be sent to this redis queue 
rule_builder_queue_name = 'integrates*'

#setting verify ssl from Linkshadow general settings
verifySsl = True
if redisClient.hget('settingsGeneral','verifySslCertificate') == '0':
    verifySsl = False

# turn on/off print flag
PRINT_FLAG=1

#following function can be used of python default print function
# example: print_log('message','INFO')
# ['INFO','DEBUG','ERROR']
def print_lib(data,print_type='INFO'):
    if PRINT_FLAG==1:
        print(str(datetime.now())+' '+'['+print_type+']'+' '+data)
    else:
        pass


def read_file(path):
    file = open(path, "r")
    data = file.read()
    file.close()
    return data

def read_json(path):
    data = {}
    if os.path.isfile(path):
        with open(path) as f:
            data = json.load(f)
    return data

def get_settings_data():
    settings_file = str(dirname + '/settings.json')
    # print(settings_file)
    settings_data = read_json(settings_file)
    # print (settings_data)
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
    last_runtime = config_data['lastCronRuntime']
    UTC_OFFSET_TIMEDELTA = datetime.utcnow() - datetime.now()
    try:
        last_runtime = str(dateutil.parser.parse(
            last_runtime)+UTC_OFFSET_TIMEDELTA)
    except:
        last_runtime = ''
    return last_runtime

def write_file(path, data):
    file = open(path, "w+")
    file.write(data)
    file.close()

def write_json(path, data):
    if os.path.isfile(path):
        with open(path, 'w') as json_file:
            json.dump(data, json_file)

def write_statistics(log_type_, last_runtime_):
    configPath = str(dirname + '/stats.json')
    config_data_ = read_json(configPath)
    if 'statistics' not in config_data_:
        config_data_['statistics'] = {}
    config_data_['statistics'][log_type_] = last_runtime_
    write_json(configPath, config_data_)

def datetime_range(start=None, end=None):
    datelistTmp = pd.date_range(start = start, end = end, freq = "H").to_pydatetime()
    datelist    = [d for d in reversed(datelistTmp)]
    return datelist

#use the following function to get useragent name
def useragent():
    return 'Linkshadow/Integrations'

#use this function to get request data
def get_request(url, params={}, headers={}):
    response = requests.get(url, params=params, headers=headers, proxies=proxies, verify=verifySsl,timeout=300)
    return response

#use this function to post data
def post_request(url, data={}, headers={}):
    response = requests.post(url, data=data, headers=headers, proxies=proxies, verify=verifySsl,timeout=300)
    return response

#----------------------------#
# Global Declaration
#----------------------------#

PLUGIN_NAME = get_config_data()['id']
print(PLUGIN_NAME)
EVENT_KEYS = ['host_id','event_name','host_name','source_mac','source_ip','event_severity','task_name',"group_name","event_id","event_type","event_type_display_name",'published_time',"registered_time","event_description",'MD5', 'Application_type','Component', 'Path_to_object', 'User', 'Object_name', 'Database_release_date', 'Error', 'Result_description', 'Threat_level', 'Name', 'Application_path','Process_ID', 'Reason', 'Precision', 'Type', 'Object', 'Object_type', 'SHA256', 'Event_des_type','ls_uid','raw_message','time','timeepoch']

# EVENT_KEYS = ['host_name','event_name',"host_id",'source_mac','source_ip','event_severity','task_name',"group_name","event_id","event_type","event_type_display_name",'published_time',"registered_time","User","component","result_description","object_type","path","reason","threat_name","event_description",'raw_message','time','timeepoch']
KASP_HOST_DB = '/data/datastore/sqlite3/plugins/'+str(PLUGIN_NAME)+'/kaspersky_asset_info.db3'
KASP_HOST_KEYS = ['host_id','host_name','host_display_name','host_FQDN_name','host_windows_name','host_location','group_id','group_name','product_name','product_version','unassigned','network_agent_id','connection_flag','DNS_name','platform_type','platform_type_str','os_build_number','os_name','os_major_ver','os_minor_ver','virus_count','real_time_protection_state','cloud_edr_status','host_created','last_updated_hostinfo_time','last_seen','last_antivirus_update_time','last_full_scan','real_time_protection_state_val','event_ip','source_ip','source_mac','CPU_architecture','CPU_architecture_str','DLP_status','DLP_status_str','collaboration_servers_protection_status','collaboration_servers_protection_status_str','email_anti_virus_status','email_anti_virus_status_str','EDR_status','EDR_status_str','windows_domain_type','windows_domain_type_str','raw_message','time','timeepoch']


#----------------------------#
# Custom Dashboard Functions #
#----------------------------#

def downloadasset(data):
    print(data,"data")
    # data = data_.GET.dict()
    
    output      = []
    filetype    = data.get('filetype')
    datenow_obj = datetime.now()
    output_dict = {}
    if filetype == 'csv':
        response_format = 'csv'
        if os.path.exists(KASP_HOST_DB):
            conn = sqlite3.connect(KASP_HOST_DB)
            c = conn.cursor()
            keys = []
            key_query = 'PRAGMA table_info(kaspersky_asset_info);'
            keys_info = c.execute(key_query).fetchall()
            csv_string = ''
            for key in keys_info:
                keys.append(key[1])
            query1 = "select * from kaspersky_asset_info;"
            host_details = c.execute(query1).fetchall()
            csv_string+=','.join(['"'+str(j)+'"' for j in keys])+'\n'
            for i in host_details:
                csv_string+=','.join(['"'+str(j).replace('"','')+'"' for j in i])+'\n'
            conn.commit()
            conn.close()
            if 'download' in data:
                if data['download']=='1':
                    output_dict = {"content_type": "csv", "data": csv_string, "download": 1, "file_name": "DeviceDetails_"+str(datenow_obj.strftime('%s'))+".csv"}
                else:
                    output_dict = {"content_type": "csv", "data": csv_string, "download": 0, "file_name": "DeviceDetails_"+str(datenow_obj.strftime('%s'))+".csv"}
            else:
                output_dict = {"content_type": "csv", "data": csv_string, "download": 0, "file_name": "DeviceDetails_"+str(datenow_obj.strftime('%s'))+".csv"}

    return output_dict

#=============================================================================#
## Fuction for Showing Summary Details and alerts in Entity Inspector ##
#=============================================================================#
def get_sqlite_data(data):
    
    mac =data.get("mac")
    ip =data.get("ip","")
    timeframe = data.get('time_filter')
    
    if 'uuid' in str(mac):
        pass 
    else:
        mac= mac.lower()
    
    all_data1            = []
    kaspersky_all_data   =[]
    Endpointrecords      = []
    endpoint_device_list = []
    
    if timeframe =='day':
        start_date = datetime.now()-timedelta(days=1)
    if timeframe =='3day':
        start_date = datetime.now()-timedelta(days=3)
    if timeframe =='7day':
        start_date = datetime.now()-timedelta(days=7)
    if timeframe =='month':
        start_date = datetime.now()-timedelta(days=30)
    if timeframe =='2month':
        start_date = datetime.now()-timedelta(days=60)

    end_date   = datetime.now()
    datelist   = datetime_range(start_date,end_date)
    
    start_time = start_date.strftime('%s')
    end_time   = end_date.strftime('%s')
    # display_fields_summary = ["source_mac","source_ip","host_display_name","group_name","os_name","platform_type",'virus_count']
    display_fields_summary =KASP_HOST_KEYS
    return_data = {'alerts': {'data': [], 'displayFields': []},'summary':{'data':[],'displayFields':[]},'content':{'data':[]}}

    if mac:
        enpoint_device = mac
    elif ip:
        enpoint_device = ip

    db = '/data/datastore/sqlite3/plugins/'+str(PLUGIN_NAME)
    
    if os.path.exists(db):

        file_name = 'kaspersky_asset_info.db3'
        full_path = KASP_HOST_DB
            
        if os.path.exists(full_path):
            
            conn      = sqlite3.connect(full_path)
            c         = conn.cursor()
            if mac:
                query     = 'SELECT * FROM kaspersky_asset_info WHERE source_mac = "'+mac+'";'        # raise ValueError(query) WHERE source_mac = "'+mac+'"  WHERE "time" >="'+start_epoch+'" "lastIpUsed"= "'+ip+'" OR
            # if ip:
            #     query     = 'SELECT *  FROM kaspersky_asset_info WHERE source_ip = "'+ip+'";'        # raise ValueError(query) WHERE source_mac = "'+mac+'"  WHERE "time" >="'+start_epoch+'" "lastIpUsed"= "'+ip+'" OR
            
            data      = c.execute(query).fetchall()
            # print (data,"host")
            
            if len(data)>=1:
                for row_ in data:
                    # print (row_)
                    # raise ValueError(row_)
                    dict_ = dict(zip(KASP_HOST_KEYS,row_))

                    if enpoint_device not in endpoint_device_list:
                        endpoint_device_list.append(enpoint_device)
                        all_data1.append(dict_)       
                        break
    
    if len(display_fields_summary)>=1:
        return_data['summary'] = {'displayFields':display_fields_summary,'data':all_data1}
    else:
        return_data['summary'] = {'displayFields':display_fields_summary,'data':[]}
    
    ####
        # get endpoint alert Details from parquet
    ####
    # ['host_name','source_mac','event_severity','task_name',"group_name","event_id","event_type","event_type_display_name",'published_time',"registered_time","User","component","result_description","object_type","path","reason","threat_name","event_description",'raw_message','timeepoch']
    alerts_display_fields =["source_mac","source_ip","host_name","event_type_display_name","published_time","result_description","event_severity","group_name"]
    dbPath    = '/data/datastore/sqlite3/plugins/'+str(PLUGIN_NAME)+'/kaspersky_detection_logs'
    if os.path.exists(dbPath):
        for date_ in datelist:
            date      = date_.strftime('%d-%m-%Y')
            hour      = int('%02d'%(date_.hour))

            if mac:
                try:
                    fp = pq.read_table(
                        source=dbPath,
                        columns=EVENT_KEYS,
                        filters=[('date', '=', date),('log_hour', '=', hour) ]
                    )
                    result = fp.to_pandas()
                    # print(result)
                    
                    res = result[result['source_mac'].str.contains(mac)]
                    Endpointrecords = res.to_dict(orient='records')
                    # print(Endpointrecords)

                    for dic in Endpointrecords:
                        kaspersky_all_data.append(dic)
                        kaspersky_all_data =  {v['id']:v for v in kaspersky_all_data}.values()
                    # # print(kaspersky_all_data)
                except Exception as ex:
                    print (ex)

                    pass

            if ip:
                try:
                    fp = pq.read_table(
                        source=dbPath,
                        columns=EVENT_KEYS,
                        filters=[('date', '=', date),('log_hour', '=', hour)]
                    )
                    # print(fp.num_rows)
                    result = fp.to_pandas()
                    # print(result['source_ip'])
                    res = result[result['source_ip'].str.contains(ip)]
                    Endpointrecords = res.to_dict(orient='records')
                    # print(Endpointrecords)
                    for dic in Endpointrecords:
                        kaspersky_all_data.append(dic)
                        # print(kaspersky_all_data)
                        kaspersky_all_data =  {v['id']:v for v in kaspersky_all_data}.values()
                    # print(kaspersky_all_data,"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")
                except Exception as ex:
                    print (ex)
                    pass

        if len(alerts_display_fields) >= 1:
            return_data['alerts'] = {'displayFields':alerts_display_fields,'data':kaspersky_all_data}
        else:
            return_data['alerts'] = {'displayFields':alerts_display_fields,'data':[]}
        # print(return_data['alerts'] )

    # print(return_data)
    return return_data
    
#-----------------------------------------------------------------#
# Function for creating Aditional Assets in AssetAutodiscovery
#-----------------------------------------------------------------#

def get_asset_list(timeframe):
    
    # raise ValueError(timeframe)
    if timeframe =='day':
        start_date = datetime.now()-timedelta(days=1)
    if timeframe =='3day':
        start_date = datetime.now()-timedelta(days=3)
    if timeframe =='7day':
        start_date = datetime.now()-timedelta(days=7)
    if timeframe =='month':
        start_date = datetime.now()-timedelta(days=30)
    if timeframe =='2month':
        start_date = datetime.now()-timedelta(days=60)

    asset_list  = []
    end_date    = datetime.now()
    datelist    = datetime_range(start_date,end_date)
    start_time  = start_date.strftime('%s')
    end_time    = end_date.strftime('%s')

    return_data = {}
    ip_list     = []
    all_data1   = []

    keys = KASP_HOST_KEYS

    db   = '/data/datastore/sqlite3/plugins/'+str(PLUGIN_NAME)
    
    if os.path.exists(db):
   
        file_name = 'kaspersky_asset_info.db3'
        
        full_path = db+'/'+file_name
        
        
        if os.path.exists(full_path):
            
            conn      = sqlite3.connect(full_path)
            c         = conn.cursor()
            query     = 'SELECT * FROM kaspersky_asset_info WHERE "time" >="'+start_time+'";'
            data      = c.execute(query).fetchall()
            
            if len(data)>=1:
                for row_ in data:                     
                    values = [j_ for j_ in row_]                
                    dict_  = dict(zip(keys,values))                       
                    all_data1.append(dict_)
            
            for asset_data in all_data1:
                asset_basic = {}
                assetData   = asset_data
                
                if assetData['source_mac']!= '':
                    SourceMac = assetData['source_mac'].lower() 
                    maclist   = redisClient.smembers('maclist')
                    print(SourceMac in maclist)
                    mac       = SourceMac in maclist
                    
                    if mac:
                        
                        continue
                    else:

                        pass
                
                if assetData['source_ip'] != '' and ':' not in str(assetData['source_ip']):

                    asset_basic['hostname']           = assetData['host_display_name']
                    ip                                = assetData['source_ip']
                    asset_basic['source_ip']          = assetData['source_ip']
                    asset_basic['additional_details'] = {'Hostname':assetData['host_name'],'Platform':assetData['os_name'],'GroupList':assetData['group_name'],'PlatformType':assetData['platform_type_str']}
                    asset_basic['last_seen_epoch']    = int(dateutil.parser.parse(assetData['last_seen']).strftime('%s'))
                    asset_basic['last_seen']          =  dateutil.parser.parse(assetData['last_seen']).strftime('%Y-%m-%d %H:%M:%S')                   
                    asset_basic['first_seen']         = dateutil.parser.parse(assetData['host_created']).strftime('%Y-%m-%d %H:%M:%S')     
                    # print(ip)
                    if ip not in ip_list:
                        ip_list.append(ip)
                        asset_list.append(asset_basic)    
                else:
                    pass              
    
    return asset_list

#----------------------------#
# BlockCountRatio Functions
#----------------------------#

def get_ls_configured_device_ips():

    ip_list   = []
    devicenames = redisClient.smembers('deviceNames')
    # print(devicenames)
    for name in devicenames:
        ip = redisClient.hget('settingsDevice:'+name, 'ip')
        ip_list.append(ip)
    # print(ip_list)
    return ip_list

def get_blockcount(epochTime):
    
    epochTime = int(epochTime)
    dateTime=str(datetime.fromtimestamp(epochTime).strftime('%d-%m-%Y')+'_'+'%02d'%(datetime.fromtimestamp(epochTime)).hour)

    DATE = dateTime.split('_')[0]
    # print (type(DATE))
    HOUR = int(dateTime.split('_')[1])
    print(DATE,HOUR)
    SIEMDATA = redisClient.hlen('settingsSiem')
    ipList = get_ls_configured_device_ips()
    settingsData = get_settings_data()
    result_list =[]
    for setting in settingsData:
        domain = setting.get('ipAddress')
        
        if SIEMDATA == 0 or (SIEMDATA > 0 and (domain not in ipList)):
            
            dbPath = '/data/datastore/sqlite3/plugins/' + str(PLUGIN_NAME) +'/kaspersky_detection_logs'
            
            try:
                fp = pq.read_table(
                            source=dbPath,
                            
                            filters=[('date', '=', DATE),('log_hour', '=', HOUR)]
                        )
                result = fp.to_pandas() 
                # print(result)
                # res = result[~result['task_name'].str.contains("Null")]
                
                count = len(result)
                resp ={'Kaspersky':count}
            except Exception as err:
                print(err)
                count =''
                return {'endpoint': {}}
        else:
            resp =   {}
            pass
    # print ({'endpoint': resp})
    return {'endpoint': resp}


#----------------------------#
#test connection to the server/cloud
#----------------------------#

def test_connection(form_data={}):
    print("hello Im in testconnection ")
    ipAddress  = ''
    port       = ''
    username   = ''
    password   = ''
    if form_data:
        ipAddress  = form_data.get('ipAddress','')
        port       = form_data.get('port','')
        username   = form_data.get('username','')
        password   = form_data.get('password','')
    else:
        settings_data = get_settings_data()
        ipAddress  = settings_data[-1]['ipAddress']
        port       = settings_data[-1]['port']
        username   = settings_data[-1]['username']
        password   = settings_data[-1]['password']
    username =username.encode('ascii')
    password =password.encode('ascii')
    session = requests.session()
    user = b64encode(username).decode("utf-8")
    pwd = b64encode(password).decode("utf-8")
     
    headers = {'Authorization' : 'KSCBasic user="%s", pass="%s", internal="0"' %(user,pwd),"Content-Type": "application/json" }

    jsonBody ={}
    
    url = 'https://'+ipAddress+':'+port+'/api/v1.0/login'
    session = requests.session()
    try:
        response = session.post(url,data=jsonBody,headers=headers,verify=False)
        print (response)
        if response.status_code == 200:
            res = {'status': '1','message':'Success'}
        else:
            res = {'status': '0', 'message': 'Authentication Failed'}
        return res
    except Exception as err:
        return {'status': '0','message': str(err)}
     

#----------------------------#
#       Plugin Settings
#----------------------------#

def save_plugin_settings(data):
    now = datetime.now().strftime("%s")
    data['epoch'] = now
    settings = get_settings_data()
    if data.get('uid'):
        for r in range(len(settings)):
            if 'uid' in settings[r] and settings[r]['uid'] == data.get('uid'):
                settings[r] = data
    else:

        settings = [data]
    write_file(str(dirname + '/settings.json'),json.dumps(settings))
    res = {'status': 'success', 'data':settings}
    return res

def delete_plugin_settings(data):
    settings = get_settings_data()
    
    settings = list(filter(lambda item: item.get("uid", "") != data.get("uid"), settings))
    write_file("{}/settings.json".format(dirname), json.dumps(settings))
    return {"status": "success", "data": settings, "t": data.get("uid")}


#this function will be called before main running main function
#----------------------------#
#       Test Connection 
#----------------------------#
def test_connection_before_run():
    
    print ("Testing connection before run")
    response = test_connection()
    pluginName = get_config_data()['pluginName']
    if response:
        if response.get('status', '') == '0':
            data = {
                "alertType": "plugin",
                "code": 1671005604,
                "name": "Endpoint Kaspersky Authentication Failed",
                "desc": "",
                "label": "Endpoint Kaspersky Authentication Failed",
                "usage": "",
                "showBadge": 1,
                "toEmail": 1,
                "additionalFields": {
                    "PluginId": pluginName,
                },
                "lastUpdatedTime": datetime.now().strftime("%s")
            }
            # print (data)
            ls_common.insertSystemAlerts(data)


#----------------------------#
#        Login
#----------------------------#
# Code without package
# def kaspersky_login(ipAddress,port,user,pwd,session):
#     # print(user,pwd)
#     headers = {'Authorization' : 'KSCBasic user="%s", pass="%s", internal="0"' %(user,pwd),"Content-Type": "application/json" }

#     jsonBody ={}
    
#     url = 'https://'+ipAddress+':'+port+'/api/v1.0/login'
    
#     response = session.post(url,data=jsonBody,headers=headers,verify=False)
    
#     if response.status_code == 200:
        
#         login_url = "https://"+ipAddress+':'+port+"/api/v1.0/HostGroup.FindGroups"
        
#         common_headers = {
#             "Content-Type": "application/json"
#         }
#         data = {"wstrFilter": "", "vecFieldsToReturn": ['id', 'name'], "lMaxLifeTime": 100}
#         response = session.post(url=login_url, headers=common_headers, data=json.dumps(data), verify=False)
        
#         if response.status_code == 200:
#             strAccessor = json.loads(response.text)['strAccessor']
#             res = {'status': '1','message':'Success', 'data' : strAccessor}
#         else:
#             res = {'status': '0', 'message': response["PxgError"]["message"]}  
#     else:
#         res = {'status': '0', 'message': 'Authentication Failed'}
#     return res
#----------------------------#
#    Getting Groupid
#----------------------------#
# def get_search_results(ipAddress,port,strAccessor,session):
  
#     url = 'https://'+ipAddress+':'+port+'/api/v1.0/ChunkAccessor.GetItemsCount'
#     common_headers = {
#             'Content-Type': 'application/json',
#         }
#     data = {"strAccessor": str(strAccessor)}
    
#     response = session.post(url=url, headers=common_headers, data=json.dumps(data), verify=False)
 
#     if response.status_code == 200:
#         items_count = json.loads(response.text)['PxgRetVal']
        
#         start = 0
#         # step = 1
#         # results = list()
#         # while start < items_count:
#         url = "https://"+ipAddress+':'+port+"/api/v1.0/ChunkAccessor.GetItemsChunk"
#         data1 = {"strAccessor": strAccessor, "nStart": 0, "nCount": items_count}

#         response = session.post(url=url, headers=common_headers, data=json.dumps(data1), verify=False)
        
#         results = json.loads(response.text)['pChunk']['KLCSP_ITERATOR_ARRAY']          
    
#         # start += step
        
#         return results
                                          
# # #----------------------------#
# #      Getting groups
# # #----------------------------#    
# def kaspersky_host_group(groups):
#     my_dict = {}
#     for group in groups:
#         # print(group['value']['name'])
        
#         if group['value']['name'] == 'KATA':
            
#             group_id= str(group['value']['id']) 
#             my_dict = {'gId': group_id, 'gCount': groups}
#             return my_dict
#         else:
#             pass
# # #----------------------------#
# #      Getting hosts
# # #----------------------------#
# def kaspersky_host_api(ip,port,group_id,session):
    
#     host_url = "https://"+ip+':'+port+"/api/v1.0/HostGroup.FindHosts"
#     common_headers = {
#         'Content-Type': 'application/json',
#     }
#     data = {"wstrFilter": "(KLHST_WKS_GROUPID = " + str(group_id) + ")",
           
#             "vecFieldsToReturn": ["KLHST_WKS_DN","KLHST_WKS_GROUPID","KLHST_WKS_CREATED","KLHST_WKS_LAST_VISIBLE","KLHST_WKS_KEEP_CONNECTION","KLHST_WKS_LAST_INFOUDATE","KLHST_WKS_LAST_UPDATE","KLHST_WKS_HOSTNAME","KLHST_INSTANCEID","KLHST_WKS_WINHOSTNAME","KLHST_WKS_DNSNAME","KLHST_WKS_FQDN","KLHST_WKS_PTYPE","KLHST_WKS_OS_NAME","KLHST_WKS_OS_VER_MAJOR","KLHST_WKS_OS_VER_MINOR","KLHST_WKS_LAST_FULLSCAN","KLHST_WKS_VIRUS_COUNT","KLHST_WKS_RTP_STATE","KLHST_WKS_IP_LONG","KLHST_WKS_FROM_UNASSIGNED","KLHST_WKS_CPU_ARCH","KLHST_WKS_OS_BUILD_NUMBER","KLHST_WKS_ANTI_SPAM_STATUS","KLHST_WKS_DLP_STATUS","KLHST_WKS_COLLAB_SRVS_STATUS","KLHST_WKS_EMAIL_AV_STATUS","KLHST_WKS_EDR_STATUS","name","KLHST_WKS_WINDOMAIN_TYPE","KLHST_LOCATION","KLHST_WKS_CEDR_STATUS"], "lMaxLifeTime": 100}
#     response = session.post(url=host_url, headers=common_headers, data=json.dumps(data), verify=False)
    
#     if 'strAccessor' in json.loads(response.text):
#         str_Accessor = json.loads(response.text)['strAccessor']
#         hosts = get_search_results(ip,port,str_Accessor,session)
        
#         for host in hosts:
#             parse_kasp_host_data(host['value'])
                
#             # print(host['value']['KLHST_WKS_FQDN'] + " - " +  host['value']['KLHST_WKS_HOSTNAME'] + " - " +  host['value']['KLHST_WKS_DN'])
#----------------------------#
#        Login
#----------------------------#
def GetServer(ipAddress,port,user,pwd):
    
    server_address = ipAddress
    server_port = port
    server_url = 'https://'+server_address+':'+ str(server_port)

    username = user
    password = pwd
   
    server = KlAkAdmServer.Create(server_url, username, password, verify = False)
    return server
#----------------------------#
#     Find group
#----------------------------#
def find_groups(server):
    group_dict ={}
    strAccessor =KlAkHostGroup(server).FindGroups("", ['id', 'name'],[],{'KLGRP_FIND_FROM_CUR_VS_ONLY': True}, lMaxLifeTime = 100).OutPar('strAccessor')
    # print(strAccessor)
    nStart = 0
    nStep = 100
    oChunkAccessor = KlAkChunkAccessor (server)    
    nCount = oChunkAccessor.GetItemsCount(strAccessor).RetVal()
    # print("Found groups for query string:", nCount)
    
    while nStart < nCount:
        oChunk = oChunkAccessor.GetItemsChunk(strAccessor, nStart, nStep)
        oGroups = oChunk.OutPar('pChunk')['KLCSP_ITERATOR_ARRAY']

        for oObj in oGroups:
            group_dict[oObj["name"]] = oObj["id"]
           
        nStart += len(oGroups)
    
    return group_dict
    
#----------------------------#
#     Asset Collection
#----------------------------#
def FindHostsByQueryString(server, strQueryString):

    # print("Query string: " + strQueryString)

    strAccessor =KlAkHostGroup(server).FindHosts(strQueryString, ["KLHST_PRCST_PRODUCT_NAME","KLHST_PRCST_PRODUCT_VERSION","KLHST_WKS_DN","KLHST_WKS_GROUPID","KLHST_WKS_CREATED","KLHST_WKS_LAST_VISIBLE","KLHST_WKS_KEEP_CONNECTION","KLHST_WKS_LAST_INFOUDATE","KLHST_WKS_LAST_UPDATE","KLHST_WKS_HOSTNAME","KLHST_INSTANCEID","KLHST_WKS_WINHOSTNAME","KLHST_WKS_DNSNAME","KLHST_WKS_FQDN","KLHST_WKS_PTYPE","KLHST_WKS_OS_NAME","KLHST_WKS_OS_VER_MAJOR","KLHST_WKS_OS_VER_MINOR","KLHST_WKS_LAST_FULLSCAN","KLHST_WKS_VIRUS_COUNT","KLHST_WKS_RTP_STATE","KLHST_WKS_IP_LONG","KLHST_WKS_FROM_UNASSIGNED","KLHST_WKS_CPU_ARCH","KLHST_WKS_OS_BUILD_NUMBER","KLHST_WKS_ANTI_SPAM_STATUS","KLHST_WKS_DLP_STATUS","KLHST_WKS_COLLAB_SRVS_STATUS","KLHST_WKS_EMAIL_AV_STATUS","KLHST_WKS_EDR_STATUS","name","KLHST_WKS_WINDOMAIN_TYPE","KLHST_LOCATION","KLHST_WKS_CEDR_STATUS"], [], {'KLGRP_FIND_FROM_CUR_VS_ONLY': True}, lMaxLifeTime = 60 * 60).OutPar('strAccessor')

    nStart = 0
    nStep = 100
    oChunkAccessor = KlAkChunkAccessor (server)    
    nCount = oChunkAccessor.GetItemsCount(strAccessor).RetVal()
    
    oResult = KlAkArray([])
    while nStart < nCount:
        oChunk = oChunkAccessor.GetItemsChunk(strAccessor, nStart, nStep)
        oHosts = oChunk.OutPar('pChunk')['KLCSP_ITERATOR_ARRAY']
        # print(oHosts)
        parse_kasp_host_data(oHosts)
        nStart += nStep

#----------------------------#
#    Asset Details Parsing
#----------------------------#

dict_host ={} 
mac_dict ={} 
     
def parse_kasp_host_data(data):
    sql_query_list = [] 
    for host_data in data:
        sql_query=""
        
        dict_host['raw_message'] = str(host_data).replace("'",'"')

        dict_host['host_id'] = str(host_data.GetValue("KLHST_WKS_HOSTNAME"))if 'KLHST_WKS_HOSTNAME' in host_data else ''
        dict_host['host_name'] = str(host_data.GetValue("KLHST_WKS_WINHOSTNAME"))if 'KLHST_WKS_WINHOSTNAME' in host_data else ''
        dict_host['host_display_name'] = str(host_data.GetValue("KLHST_WKS_DN"))if 'KLHST_WKS_DN' in host_data else ''
        dict_host['host_FQDN_name'] = str(host_data.GetValue("KLHST_WKS_FQDN"))if 'KLHST_WKS_FQDN' in host_data else ''
        dict_host['host_windows_name'] = str(host_data.GetValue("KLHST_WKS_WINHOSTNAME"))if 'KLHST_WKS_WINHOSTNAME' in host_data else ''
        dict_host['host_location'] = str(host_data.GetValue("KLHST_LOCATION"))if 'KLHST_LOCATION' in host_data else ''

        dict_host['product_name'] = str(host_data.GetValue("KLHST_PRCST_PRODUCT_NAME"))if 'KLHST_PRCST_PRODUCT_NAME' in host_data else ''
        dict_host['product_version'] = str(host_data.GetValue("KLHST_PRCST_PRODUCT_VERSION"))if 'KLHST_PRCST_PRODUCT_VERSION' in host_data else ''

        dict_host['group_id'] = str(host_data.GetValue("KLHST_WKS_GROUPID"))if 'KLHST_WKS_GROUPID' in host_data else ''
        dict_host['group_name'] = str(host_data.GetValue("name"))if 'name' in host_data else ''
        dict_host['unassigned'] = str(host_data.GetValue("KLHST_WKS_FROM_UNASSIGNED"))if 'KLHST_WKS_FROM_UNASSIGNED' in host_data else ''
        
        
        dict_host['network_agent_id'] = str(host_data.GetValue("KLHST_INSTANCEID"))if 'KLHST_INSTANCEID' in host_data else ''
        dict_host['connection_flag'] = str(host_data.GetValue("KLHST_WKS_KEEP_CONNECTION"))if 'KLHST_WKS_KEEP_CONNECTION' in host_data else ''
        dict_host['DNS_name'] = str(host_data.GetValue("KLHST_WKS_DNSNAME"))if 'KLHST_WKS_DNSNAME' in host_data else ''
        dict_host['platform_type'] = str(host_data.GetValue("KLHST_WKS_PTYPE"))if 'KLHST_WKS_PTYPE' in host_data else ''

        dict_host['os_build_number'] = str(host_data.GetValue("KLHST_WKS_OS_BUILD_NUMBER"))if 'KLHST_WKS_OS_BUILD_NUMBER' in host_data else ''
        dict_host['os_name'] = str(host_data.GetValue("KLHST_WKS_OS_NAME"))if 'KLHST_WKS_OS_NAME' in host_data else ''
        dict_host['os_major_ver'] = str(host_data.GetValue("KLHST_WKS_OS_VER_MAJOR"))if 'KLHST_WKS_OS_VER_MAJOR' in host_data else ''
        dict_host['os_minor_ver'] = str(host_data.GetValue("KLHST_WKS_OS_VER_MINOR"))if 'KLHST_WKS_OS_VER_MINOR' in host_data else ''

        dict_host['virus_count'] = str(host_data.GetValue("KLHST_WKS_VIRUS_COUNT")['value'])if 'KLHST_WKS_VIRUS_COUNT' in host_data else ''
        dict_host['real_time_protection_state'] = str(host_data.GetValue("KLHST_WKS_RTP_STATE"))if 'KLHST_WKS_RTP_STATE' in host_data else ''
      
        dict_host['cloud_edr_status'] = str(host_data.GetValue("KLHST_WKS_CEDR_STATUS"))if 'KLHST_WKS_CEDR_STATUS' in host_data else ''      

        host_created = str(host_data.GetValue("KLHST_WKS_CREATED")['value']) if 'KLHST_WKS_CREATED' in host_data else ""
        if host_created:
            h_time = host_created.replace("T", " ").replace("Z","")
            dict_host['host_created'] = dateutil.parser.parse(h_time).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%Y/%m/%d %H:%M:%S")
        else:
            dict_host['host_created'] = ""
        
        host_info_time = str(host_data.GetValue('KLHST_WKS_LAST_INFOUDATE')['value']) if 'KLHST_WKS_LAST_INFOUDATE' in host_data else ""
        if host_info_time:
            hi_time = host_info_time.replace("T", " ").replace("Z","")
            dict_host['last_updated_hostinfo_time'] = dateutil.parser.parse(hi_time).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%Y/%m/%d %H:%M:%S")
        else:
            dict_host['last_updated_hostinfo_time'] = ""

        last_visible = str(host_data.GetValue('KLHST_WKS_LAST_VISIBLE')['value']) if 'KLHST_WKS_LAST_VISIBLE' in host_data else ''
        if last_visible:
            l_seen = last_visible.replace("T", " ").replace("Z","")
            dict_host['last_seen'] =dateutil.parser.parse(l_seen).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%Y/%m/%d %H:%M:%S")
            dict_host['time'] = dateutil.parser.parse(l_seen).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%s")
            dict_host['timeepoch'] = dateutil.parser.parse(l_seen).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%s")
        else:
            dict_host['last_seen'] = ""
            dict_host['time'] = ""
            dict_host['timeepoch'] = ""

        anti_v_update = str(host_data.GetValue('KLHST_WKS_LAST_UPDATE')['value']) if 'KLHST_WKS_LAST_UPDATE' in host_data else ''
        if anti_v_update:
            an_vir_update =anti_v_update.replace("T", " ").replace("Z","")
            dict_host['last_antivirus_update_time'] = dateutil.parser.parse(an_vir_update).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%Y/%m/%d %H:%M:%S")
        else:
            dict_host['last_antivirus_update_time'] = ""

        platform_dict ={'-1':'Unknown', '0' : 'MSDOS, Windows 3.xx, Windows 9x/Me' ,'1' :'OS/2','2' :'Windows NT/2000/XP/2003/Vista','3'  :'OSF' ,'4'  : 'VMS' ,'5'  :'Novell', '6'  : 'Linux','7'  :'BSD' ,'8'  :'Windows Mobile','9'  :'Symbian Mobile','10' :'MAC OS','11' :'BlackBerry OS','12' :'Android OS','13':'iOS' ,'14':'Windows Phone OS','15': 'UEFI embedded','16' : 'Kaspersky OS',"999":""}
        p_typ = str(host_data.GetValue('KLHST_WKS_PTYPE')) if 'KLHST_WKS_PTYPE' in host_data else ''
        p_typ_val = platform_dict.get(p_typ,"999")
        dict_host['platform_type_str'] = str(p_typ_val)
        
        scan_date =str(host_data.GetValue('KLHST_WKS_LAST_FULLSCAN')['value']) if 'KLHST_WKS_LAST_FULLSCAN' in host_data else ''
        if scan_date:
            scan = scan_date.replace("T", " ").replace("Z","")
            dict_host['last_full_scan'] = dateutil.parser.parse(scan).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%Y/%m/%d %H:%M:%S")
        else:
            dict_host['last_full_scan'] = ""
      
        real_time_prot_dict ={'0' : "Unknown","1" : "Stopped","2" : "Suspended","3" : "Starting","4" :"Running (if anti-virus application does not support categories of state Running)","5" :"Running with maximum protection","6" : "Running for maximum speed","7" : "Running with recommended settings","8" : "Running with custom settings","9" : "Failure","999":""}
        real_time = str(host_data.GetValue('KLHST_WKS_RTP_STATE')) if 'KLHST_WKS_RTP_STATE' in host_data else ''
        real_time_val = real_time_prot_dict.get(real_time,"999")    
        dict_host['real_time_protection_state_val'] = str(real_time_val)
        
        host_ip = host_data.GetValue("KLHST_WKS_IP_LONG")['value']if (host_data.GetValue("KLHST_WKS_IP_LONG") !="" ) else ''
        
        dict_host['event_ip'] =  str(ipaddress.ip_address(host_ip)) 
        if dict_host['event_ip'].split(".")[0] =="127":
            settings_data = get_settings_data()
            sys_ip = settings_data[0]['ipAddress']
            dict_host['source_ip'] = sys_ip
        else:
            dict_host['source_ip'] = dict_host['event_ip']
          
        if (redisClient.get("hostnameMac:"+str(dict_host.get('host_windows_name',""))) is not None):
            sourceMac = json.loads(redisClient.get("hostnameMac:"+str(dict_host['host_windows_name'])))
            for k in sourceMac:
                dict_host['source_mac'] =  k['mac'] if k !='' else ""
        else:
            dict_host['source_mac'] = ""
        
        cpu_arch_dict ={"0" : "CPU architecture is unknown","1" : "CPU architecture is x86","2" : "CPU architecture is x64","4" : "CPU architecture is arm64","999":""}
        cpu_arch =str(host_data.GetValue('KLHST_WKS_CPU_ARCH')) if 'KLHST_WKS_CPU_ARCH' in host_data else ''
        cpu_arch_val = cpu_arch_dict.get(cpu_arch,"999")
        dict_host['CPU_architecture'] = str(host_data.GetValue('KLHST_WKS_CPU_ARCH')) if 'KLHST_WKS_CPU_ARCH' in host_data else ''
        dict_host['CPU_architecture_str'] = str(cpu_arch_val)

        dict_host['anti_spam_status'] = str(host_data.GetValue('KLHST_WKS_ANTI_SPAM_STATUS')) if 'KLHST_WKS_ANTI_SPAM_STATUS' in host_data else ''
        anti_spam_dict ={'0': 'Unknown','1': 'Stopped','2': 'Paused','3': 'Starting','4': 'Running','9': 'Failed','10': 'Not installed','11': 'No license','999':""}
        anti_spam = str(host_data.GetValue('KLHST_WKS_ANTI_SPAM_STATUS')) if 'KLHST_WKS_ANTI_SPAM_STATUS' in host_data else ''
        dict_host['anti_spam_status_str'] = str(anti_spam_dict.get(anti_spam,"999"))

        dict_host['DLP_status'] = str(host_data.GetValue('KLHST_WKS_DLP_STATUS')) if 'KLHST_WKS_DLP_STATUS' in host_data else ''
        dlp_dict ={'0':'Unknown','1':'Stopped','2':'Paused','3':'Starting','4':'Running','9':'Failed','10':'Not installed','11':'No license',"999":""}
        dlp = str(host_data.GetValue('KLHST_WKS_DLP_STATUS')) if 'KLHST_WKS_DLP_STATUS' in host_data else ''
        dict_host['DLP_status_str'] = str( dlp_dict.get(dlp,"999"))
        
        dict_host['collaboration_servers_protection_status'] = str(host_data.GetValue('KLHST_WKS_COLLAB_SRVS_STATUS')) if 'KLHST_WKS_COLLAB_SRVS_STATUS' in host_data else ''
        collab_status_dict ={'0': 'Unknown','1': 'Stopped','2': 'Paused','3': 'Starting','4': 'Running','9': 'Failed','10': 'Not installed','11': 'No license',"999":""}
        collab_stat =  str(host_data.GetValue('KLHST_WKS_COLLAB_SRVS_STATUS')) if 'KLHST_WKS_COLLAB_SRVS_STATUS' in host_data else ''
        dict_host['collaboration_servers_protection_status_str'] = str(collab_status_dict.get(collab_stat,"999"))

        dict_host['email_anti_virus_status'] = str(host_data.GetValue('KLHST_WKS_EMAIL_AV_STATUS')) if 'KLHST_WKS_EMAIL_AV_STATUS' in host_data else ''
        email_dict ={'0':'Unknown','1':'Stopped','2':'Paused','3':'Starting','4':'Running','9':'Failed','10':'Not installed','11':'No license',"999":""}
        email_stat = str(host_data.GetValue('KLHST_WKS_EMAIL_AV_STATUS')) if 'KLHST_WKS_EMAIL_AV_STATUS' in host_data else ''
        dict_host['email_anti_virus_status_str'] = str( email_dict.get(email_stat,"999"))

        dict_host['EDR_status'] = str(host_data.GetValue('KLHST_WKS_EDR_STATUS')) if 'KLHST_WKS_EDR_STATUS' in host_data else ''
        edr_dict ={'0':'Unknown','1':'Stopped','2':'Paused','3':'Starting','4':'Running','9':'Failed','10':'Not installed','11':'No license',"999":""}
        edr = str(host_data.GetValue('KLHST_WKS_EDR_STATUS')) if 'KLHST_WKS_EDR_STATUS' in host_data else ''
        dict_host['EDR_status_str']  =  str(edr_dict.get(edr,'999'))

        dict_host['windows_domain_type'] = str(host_data.GetValue('KLHST_WKS_WINDOMAIN_TYPE')) if 'KLHST_WKS_WINDOMAIN_TYPE' in host_data else ''
        windows_dict ={"0" :"Windows NT domain","1" : "Workgroup","999":""}
        windows_stat = str(host_data.GetValue('KLHST_WKS_WINDOMAIN_TYPE')) if 'KLHST_WKS_WINDOMAIN_TYPE' in host_data else ''
        dict_host['windows_domain_type_str']  =  str(windows_dict.get(windows_stat,'999'))
        
       
        sql_query += "INSERT OR REPLACE INTO kaspersky_asset_info "
        sql_query += "('{}')".format("','".join(KASP_HOST_KEYS))
    
        sql_query += ' VALUES (' + "'" + "', '".join([str(dict_host[i]).strip().replace("'", "").replace("None", "")  for i in KASP_HOST_KEYS]) + "'" + ');\n'

        update_entity_api(dict_host)
        sql_query_list.append(sql_query) 
    
    write_to_sql(sql_query_list,'kaspersky_asset_info')

def write_to_sql(sql_queries,table_name):

    dbPath = '/data/datastore/sqlite3/plugins/'+str(PLUGIN_NAME)
   
    if table_name == 'kaspersky_asset_info':
        if not os.path.exists(dbPath):
            os.makedirs(dbPath)
        con = sqlite3.connect(KASP_HOST_DB)
        c = con.cursor()
        asset_table_cols = ", ".join(["'"+i+ "' text" if i != 'host_name' else 'host_name text NOT NULL UNIQUE' for i in KASP_HOST_KEYS])
        query1= "CREATE TABLE IF NOT EXISTS kaspersky_asset_info ("+ asset_table_cols +");"
        c.execute(query1)

    con.commit()
    
    for query in sql_queries:
        try:
            c.execute(query)
            
        except:
            pass
    con.commit()
    con.close()

def update_entity_api(host_data):
    """
    Updates the entity API with the given host data.
    """
    try:
        last_seen = int(dateutil.parser.parse(host_data.get('last_seen')).strftime('%s')) if host_data.get('last_seen') else None
        first_seen = int(dateutil.parser.parse(host_data.get('host_created')).strftime('%s')) if host_data.get('host_created') else None
        os_version = f"{host_data.get('os_major_ver')}.{host_data.get('os_minor_ver')}" if host_data.get('os_major_ver') and host_data.get('os_minor_ver') else None
    except Exception as e:
        print_lib(f"Error parsing date/version for entity API: {e}", 'ERROR')
        return

    payload = {
        "entity": {
            "macAddress": host_data.get('source_mac'),
            "hostname": host_data.get('host_name'),
            "ipAddress": host_data.get('source_ip'),
            "lastSeen": last_seen,
            "source": "network",
            "subSource": "staticSubnet",
            "sensor": "master",
            "firstSeen": first_seen,
            "isManaged": None,
            "isCritical": None,
            "isWatched": None,
            "subnet": None,
            "subnetMask": None,
            "lastSeenDHCP": None,
            "lastSeenARP": None,
            "lastSeenStatic": None
        },
        "classification": {
            "probability": 1,
            "classification": None,
            "category": None,
            "type": None
        },
        "operatingSystem": {
            "probability": 1,
            "osName": host_data.get('os_name'),
            "subOSName": None,
            "version": os_version
        },
        "endpointSecurity": {
            "probability": 1,
            "endpointSecurity": "Kaspersky-endpoint"
        },
        "entityInnerData": {},
        "entityAttrs": {},
        "entityCustomAttrs": {},
        "forceUpdate": False
    }

    try:
        response = post_request('http://localhost/entity/', data=json.dumps(payload), headers={'Content-Type': 'application/json'})
        if response.status_code != 200:
            print_lib(f"Failed to update entity API. Status code: {response.status_code}, Response: {response.text}", 'ERROR')
    except Exception as e:
        print_lib(f"Error calling entity API: {e}", 'ERROR')

#----------------------------#
#     Event/Threat Detection
#----------------------------#

def get_kasp_events_malware(server):
 
    strIteratorId =KlAkEventProcessingFactory(server).CreateEventProcessing2({"KLEVP_EVENT_TASK_NAME":"Malware Scan"},["GNRL_EA_SEVERITY","hostdn","event_type","GNRL_EA_DESCRIPTION","rise_time","registration_time","event_type_display_name","KLVSRV_ID","task_display_name","group_name","event_id"], [], lifetimeSec = 60 * 60).OutPar('strIteratorId')
    # print(strIteratorId)
    nStart = 0
    nEnd = 1000
    EventProcessing = KlAkEventProcessing(server)    
    nCount = EventProcessing.GetRecordCount(strIteratorId).RetVal()
    print("Found events for query string:", nCount)
   
    oResult = KlAkArray([])
    while nStart < nCount:
        print(nStart)
        print(nEnd)
        
        oChunk = EventProcessing.GetRecordRange(strIteratorId, nStart, nEnd)
        oEvents = oChunk.OutPar('pParamsEvents')['KLEVP_EVENT_RANGE_ARRAY']
        
        kasp_parse_events(oEvents)
        print("loop 1")
       
        nStart = nEnd 
        nEnd   += 1000
   
    return oResult

def get_kasp_events_nw(server):
    strIteratorId =KlAkEventProcessingFactory(server).CreateEventProcessing2({"KLEVP_EVENT_TASK_NAME":"Network Threat Protection"},["GNRL_EA_SEVERITY","hostdn","event_type","GNRL_EA_DESCRIPTION","rise_time","registration_time","event_type_display_name","KLVSRV_ID","task_display_name","group_name","event_id"], [], lifetimeSec = 60 * 60).OutPar('strIteratorId')
    nStart = 0
    nEnd = 1000
    EventProcessing = KlAkEventProcessing(server)    
    nCount = EventProcessing.GetRecordCount(strIteratorId).RetVal()
    print("Found events for query string:", nCount)
   
    oResult = KlAkArray([])
    while nStart < nCount:
        print(nStart)
        print(nEnd)
        
        oChunk = EventProcessing.GetRecordRange(strIteratorId, nStart, nEnd)
        oEvents = oChunk.OutPar('pParamsEvents')['KLEVP_EVENT_RANGE_ARRAY']
        
        kasp_parse_events(oEvents)
        print("loop 1")
        nStart = nEnd 
        nEnd   += 1000
    return oResult 

def get_kasp_events_file(server):
    strIteratorId =KlAkEventProcessingFactory(server).CreateEventProcessing2({"KLEVP_EVENT_TASK_NAME":"File Threat Protection" },["GNRL_EA_SEVERITY","hostdn","event_type","GNRL_EA_DESCRIPTION","rise_time","registration_time","event_type_display_name","KLVSRV_ID","task_display_name","group_name","event_id"], [], lifetimeSec = 60 * 60).OutPar('strIteratorId')
    nStart = 0
    nEnd = 1000
    EventProcessing = KlAkEventProcessing(server)    
    nCount = EventProcessing.GetRecordCount(strIteratorId).RetVal()
    print("Found events for query string:", nCount)
   
    oResult = KlAkArray([])
    while nStart < nCount:
        print(nStart)
        print(nEnd)
        
        oChunk = EventProcessing.GetRecordRange(strIteratorId, nStart, nEnd)
        oEvents = oChunk.OutPar('pParamsEvents')['KLEVP_EVENT_RANGE_ARRAY']
        kasp_parse_events(oEvents)
        print("loop 1")
        nStart = nEnd 
        nEnd   += 1000
    return oResult 

def get_kasp_events_web(server):
    strIteratorId =KlAkEventProcessingFactory(server).CreateEventProcessing2({"KLEVP_EVENT_TASK_NAME":"Web Threat Protection" },["GNRL_EA_SEVERITY","hostdn","event_type","GNRL_EA_DESCRIPTION","rise_time","registration_time","event_type_display_name","KLVSRV_ID","task_display_name","group_name","event_id"], [], lifetimeSec = 60 * 60).OutPar('strIteratorId')
    nStart = 0
    nEnd = 1000
    EventProcessing = KlAkEventProcessing(server)    
    nCount = EventProcessing.GetRecordCount(strIteratorId).RetVal()
    print("Found events for query string:", nCount)
   
    oResult = KlAkArray([])
    while nStart < nCount:
        print(nStart)
        print(nEnd)
        
        oChunk = EventProcessing.GetRecordRange(strIteratorId, nStart, nEnd)
        oEvents = oChunk.OutPar('pParamsEvents')['KLEVP_EVENT_RANGE_ARRAY']
        kasp_parse_events(oEvents)
        print("loop 1")
        nStart = nEnd 
        nEnd   += 1000
    return oResult 

def get_kasp_events_firewall(server):
    strIteratorId =KlAkEventProcessingFactory(server).CreateEventProcessing2({"KLEVP_EVENT_TASK_NAME":"Firewall" },["GNRL_EA_SEVERITY","hostdn","event_type","GNRL_EA_DESCRIPTION","rise_time","registration_time","event_type_display_name","KLVSRV_ID","task_display_name","group_name","event_id"], [], lifetimeSec = 60 * 60).OutPar('strIteratorId')
    nStart = 0
    nEnd = 1000
    EventProcessing = KlAkEventProcessing(server)    
    nCount = EventProcessing.GetRecordCount(strIteratorId).RetVal()
    print("Found events for query string:", nCount)
   
    oResult = KlAkArray([])
    while nStart < nCount:
        print(nStart)
        print(nEnd)
        
        oChunk = EventProcessing.GetRecordRange(strIteratorId, nStart, nEnd)
        oEvents = oChunk.OutPar('pParamsEvents')['KLEVP_EVENT_RANGE_ARRAY']
        kasp_parse_events(oEvents)
        print("loop 1")
        nStart = nEnd 
        nEnd   += 1000
    return oResult 

def get_kasp_events_device(server):
    strIteratorId =KlAkEventProcessingFactory(server).CreateEventProcessing2({"KLEVP_EVENT_TASK_NAME":"Device Control" },["GNRL_EA_SEVERITY","hostdn","event_type","GNRL_EA_DESCRIPTION","rise_time","registration_time","event_type_display_name","KLVSRV_ID","task_display_name","group_name","event_id"], [], lifetimeSec = 60 * 60).OutPar('strIteratorId')
    nStart = 0
    nEnd = 1000
    EventProcessing = KlAkEventProcessing(server)    
    nCount = EventProcessing.GetRecordCount(strIteratorId).RetVal()
    print("Found events for query string:", nCount)
   
    oResult = KlAkArray([])
    while nStart < nCount:
        print(nStart)
        print(nEnd)
        
        oChunk = EventProcessing.GetRecordRange(strIteratorId, nStart, nEnd)
        oEvents = oChunk.OutPar('pParamsEvents')['KLEVP_EVENT_RANGE_ARRAY']
        kasp_parse_events(oEvents)
        print("loop 1")
        nStart = nEnd 
        nEnd   += 1000
    return oResult 

def get_kasp_events_mail(server):
    strIteratorId =KlAkEventProcessingFactory(server).CreateEventProcessing2({"KLEVP_EVENT_TASK_NAME":"Mail Threat Protection" },["GNRL_EA_SEVERITY","hostdn","event_type","GNRL_EA_DESCRIPTION","rise_time","registration_time","event_type_display_name","KLVSRV_ID","task_display_name","group_name","event_id"], [], lifetimeSec = 60 * 60).OutPar('strIteratorId')
    nStart = 0
    nEnd = 1000
    EventProcessing = KlAkEventProcessing(server)    
    nCount = EventProcessing.GetRecordCount(strIteratorId).RetVal()
    print("Found events for query string:", nCount)
   
    oResult = KlAkArray([])
    while nStart < nCount:
        print(nStart)
        print(nEnd)
        
        oChunk = EventProcessing.GetRecordRange(strIteratorId, nStart, nEnd)
        oEvents = oChunk.OutPar('pParamsEvents')['KLEVP_EVENT_RANGE_ARRAY']
        kasp_parse_events(oEvents)
        print("loop 1")
        nStart = nEnd 
        nEnd   += 1000
    return oResult   

def get_kasp_events_behavior(server):
    strIteratorId =KlAkEventProcessingFactory(server).CreateEventProcessing2({"KLEVP_EVENT_TASK_NAME":"Behavior Detection" },["GNRL_EA_SEVERITY","hostdn","event_type","GNRL_EA_DESCRIPTION","rise_time","registration_time","event_type_display_name","KLVSRV_ID","task_display_name","group_name","event_id"], [], lifetimeSec = 60 * 60).OutPar('strIteratorId')
    nStart = 0
    nEnd = 1000
    EventProcessing = KlAkEventProcessing(server)    
    nCount = EventProcessing.GetRecordCount(strIteratorId).RetVal()
    print("Found events for query string:", nCount)
   
    oResult = KlAkArray([])
    while nStart < nCount:
        print(nStart)
        print(nEnd)
        
        oChunk = EventProcessing.GetRecordRange(strIteratorId, nStart, nEnd)
        oEvents = oChunk.OutPar('pParamsEvents')['KLEVP_EVENT_RANGE_ARRAY']
        kasp_parse_events(oEvents)
        print("loop 1")
        nStart = nEnd 
        nEnd   += 1000
    return oResult  

def get_kasp_events_adaptive(server):
    strIteratorId =KlAkEventProcessingFactory(server).CreateEventProcessing2({"KLEVP_EVENT_TASK_NAME":"Adaptive Anomaly Control" },["GNRL_EA_SEVERITY","hostdn","event_type","GNRL_EA_DESCRIPTION","rise_time","registration_time","event_type_display_name","KLVSRV_ID","task_display_name","group_name","event_id"], [], lifetimeSec = 60 * 60).OutPar('strIteratorId')
    nStart = 0
    nEnd = 1000
    EventProcessing = KlAkEventProcessing(server)    
    nCount = EventProcessing.GetRecordCount(strIteratorId).RetVal()
    print("Found events for query string:", nCount)
   
    oResult = KlAkArray([])
    while nStart < nCount:
        print(nStart)
        print(nEnd)
        
        oChunk = EventProcessing.GetRecordRange(strIteratorId, nStart, nEnd)
        oEvents = oChunk.OutPar('pParamsEvents')['KLEVP_EVENT_RANGE_ARRAY']
        kasp_parse_events(oEvents)
        print("loop 1")
        nStart = nEnd 
        nEnd   += 1000
    return oResult 

def get_kasp_events_host(server):
    strIteratorId =KlAkEventProcessingFactory(server).CreateEventProcessing2({"KLEVP_EVENT_TASK_NAME":"Host Intrusion Prevention" },["GNRL_EA_SEVERITY","hostdn","event_type","GNRL_EA_DESCRIPTION","rise_time","registration_time","event_type_display_name","KLVSRV_ID","task_display_name","group_name","event_id"], [], lifetimeSec = 60 * 60).OutPar('strIteratorId')
    nStart = 0
    nEnd = 1000
    EventProcessing = KlAkEventProcessing(server)    
    nCount = EventProcessing.GetRecordCount(strIteratorId).RetVal()
    print("Found events for query string:", nCount)
   
    oResult = KlAkArray([])
    while nStart < nCount:
        print(nStart)
        print(nEnd)
        
        oChunk = EventProcessing.GetRecordRange(strIteratorId, nStart, nEnd)
        oEvents = oChunk.OutPar('pParamsEvents')['KLEVP_EVENT_RANGE_ARRAY']
        kasp_parse_events(oEvents)
        print("loop 1")
        nStart = nEnd 
        nEnd   += 1000
    return oResult 

def get_kasp_events_exploit(server):
    strIteratorId =KlAkEventProcessingFactory(server).CreateEventProcessing2({"KLEVP_EVENT_TASK_NAME":"Exploit Prevention" },["GNRL_EA_SEVERITY","hostname","hostdn","event_type","GNRL_EA_DESCRIPTION","rise_time","registration_time","event_type_display_name","KLVSRV_ID","task_display_name","group_name","event_id","KLVSRV_DN"], [], lifetimeSec = 60 * 60).OutPar('strIteratorId')
    nStart = 0
    nEnd = 1000
    EventProcessing = KlAkEventProcessing(server)    
    nCount = EventProcessing.GetRecordCount(strIteratorId).RetVal()
    print("Found events for query string:", nCount)
   
    oResult = KlAkArray([])
    while nStart < nCount:
        print(nStart)
        print(nEnd)
        
        oChunk = EventProcessing.GetRecordRange(strIteratorId, nStart, nEnd)
        oEvents = oChunk.OutPar('pParamsEvents')['KLEVP_EVENT_RANGE_ARRAY']
        kasp_parse_events(oEvents)
        print("loop 1")
        nStart = nEnd 
        nEnd   += 1000
    return oResult 

def get_kasp_events_web_control(server):
    strIteratorId =KlAkEventProcessingFactory(server).CreateEventProcessing2({"KLEVP_EVENT_TASK_NAME":"Web Control" },["GNRL_EA_SEVERITY","hostdn","event_type","GNRL_EA_DESCRIPTION","rise_time","registration_time","event_type_display_name","KLVSRV_ID","task_display_name","group_name","event_id"], [], lifetimeSec = 60 * 60).OutPar('strIteratorId')
    nStart = 0
    nEnd = 1000
    EventProcessing = KlAkEventProcessing(server)    
    nCount = EventProcessing.GetRecordCount(strIteratorId).RetVal()
    print("Found events for query string:", nCount)
    
    oResult = KlAkArray([])
    while nStart < nCount:
        print(nStart)
        print(nEnd)
        
        oChunk = EventProcessing.GetRecordRange(strIteratorId, nStart, nEnd)
        oEvents = oChunk.OutPar('pParamsEvents')['KLEVP_EVENT_RANGE_ARRAY']
        
        kasp_parse_events(oEvents)
        
        print("loop 1")
        nStart = nEnd 
        nEnd   += 1000
    return oResult 

# fetch data from asset DB(used in parsing)
def get_data_from_assetdb():
    item_dict_list =[]
    dbPath = KASP_HOST_DB
    if os.path.exists(dbPath):

        con = sqlite3.connect(KASP_HOST_DB)
        c = con.cursor()
        mac_query = 'SELECT "host_name","host_FQDN_name","host_display_name","source_ip","source_mac" FROM kaspersky_asset_info '
        data_sql = c.execute(mac_query).fetchall()
               
        for item in data_sql:
            item_dict ={}
            # print(item[0])
            item_dict['host_name'] = item[0]
            item_dict['host_FQDN_name'] = item[1]
            item_dict['host_display_name'] = item[2]
            item_dict['ip'] = item[3]
            # ip1 =  item[3]
            # if ip1.split(".")[0] =="127":
            #     settings_data = get_settings_data()
            #     sys_ip = settings_data[0]['ipAddress']
            #     item_dict['ip'] = sys_ip
            # else:
            #     item_dict['ip'] = ip1
              
            item_dict['mac']  =  item[4]
            item_dict_list.append(item_dict)
    # print(item_dict_list)
    return item_dict_list

#----------------------------#
#   Parse Event/Threat 
#----------------------------#
global keys 
keys = set()

def kasp_parse_events(data): 
    global keys 
    threat_parq_list = []  
    
    event_list =["Network Threat Protection","File Threat Protection","Web Threat Protection","Firewall","Device Control","Mail Threat Protection","Behavior Detection","Adaptive Anomaly Control","Host Intrusion Prevention","Exploit Prevention","Web Control"]  
    
    for event_data in data:
        
        if event_data.GetValue("GNRL_EA_SEVERITY") != 1:
            
            if event_data.GetValue("task_display_name") == "Malware Scan":
                new_dict = {}
                dict_data ={} 
                # ['host_name','event_severity','task_name',"group_name","event_id","event_type","event_type_display_name",'published_time',"registered_time","event_description","User","component","result_description","object_type","path","reason"]
                for line in event_data.GetValue("GNRL_EA_DESCRIPTION").splitlines():
                    new_dict[line.split(":",1)[0]] = line.split(":",1)[1]
                
                    # key = new_dict.keys()
                    # for k in key:
                    #     keys.add(k)
                # with open("/opt/linkshadow/dashboard/leo/plugins/installed/kaspersky_endpoint_1667895160_general/sample_event_des_mal.json","a") as f:
                #     f.write("\n")
                #     f.write(json.dumps(new_dict))
                dict_data['raw_message'] = str(event_data).replace("'",'"')
               
                dict_data['host_id']= str(event_data.GetValue("hostname")) if 'hostname' in event_data else ''
                dict_data['event_name'] = str(event_data.GetValue("hostdn")) if 'hostdn' in event_data else ''
                # print(dict_data['event_name'] )
                item_dict_list = get_data_from_assetdb()
                for item_dict in item_dict_list:
                   
                    if "~~" in dict_data['event_name']:
                        dict_data['host_name'] = dict_data['event_name'].split("~~")[0]
                        dict_data['source_mac']= item_dict['mac']
                        dict_data['source_ip']= item_dict['ip']
                        
                    elif "." in dict_data['event_name']:
                        if dict_data['event_name'] == item_dict['host_FQDN_name']:
                            dict_data['host_name'] = item_dict['host_name']
                            dict_data['source_mac']= item_dict['mac']
                            dict_data['source_ip']= item_dict['ip']
                            # dict_data['host_name'] = dict_data['event_name'].split(".")[0].upper()
                            # print(dict_data['host_name'])
                    else:
                        if dict_data['event_name'] ==item_dict['host_name']:
                            dict_data['host_name'] = dict_data['event_name']
                            dict_data['source_mac']= item_dict['mac']
                            dict_data['source_ip']= item_dict['ip']
                              

                dict_data['event_severity'] = str(event_data.GetValue("GNRL_EA_SEVERITY")) if 'GNRL_EA_SEVERITY' in event_data else ''
                dict_data['task_name'] = str(event_data.GetValue("task_display_name")) if 'task_display_name' in event_data else ''
                dict_data["group_name"] = str(event_data.GetValue("group_name")) if "group_name" in event_data else ''
                dict_data["event_id"] = str(event_data.GetValue("event_id")) if "event_id" in event_data else ''
                dict_data["event_type"] = str(event_data.GetValue("event_type")) if "event_type" in event_data else ''
               
                event_pub = str(event_data.GetValue("rise_time")['value']) if "rise_time" in event_data else ''
                e_pub = event_pub.replace("T", " ").replace("Z","")
                dict_data['published_time'] = dateutil.parser.parse(e_pub).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%Y/%m/%d %H:%M:%S")
                event_reg = str(event_data.GetValue("registration_time")['value']) if "registration_time" in event_data else ''
                e_reg = event_reg.replace("T", " ").replace("Z","")
                dict_data["registered_time"] = dateutil.parser.parse(e_reg).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%Y/%m/%d %H:%M:%S")
            
                dict_data["event_type_display_name"] = str(event_data.GetValue("event_type_display_name")) if "event_type_display_name" in event_data else ''
                dict_data["event_description"] = json.dumps(event_data.GetValue("GNRL_EA_DESCRIPTION").replace("'","").replace("'","").strip('\"')) if 'GNRL_EA_DESCRIPTION' in event_data else ''

                dict_data["MD5"] = str(new_dict["MD5"]) if "MD5" in new_dict else ""
                dict_data["Application_type"] = str(new_dict["Application type"]) if "Application type" in new_dict else ""
                dict_data["Component"] = str(new_dict["Component"]) if "Component" in new_dict else ""
                dict_data["Path_to_object"] = str(new_dict["Path to object"]) if "Path to object" in new_dict else ""
                dict_data["User"] = str(new_dict["User"]) if "User" in new_dict else ""
                dict_data["Object_name"] = str(new_dict["Object name"]) if "Object name" in new_dict else ""
                dict_data["Database_release_date"] = str(new_dict["Database release date"]) if "Database release date" in new_dict else ""
                dict_data["Error"] = str(new_dict["Error"]) if "Error" in new_dict else ""
                dict_data["Result_description"] = str(new_dict["Result description"]) if "Result description" in new_dict else ""
                dict_data["Threat_level"] = str(new_dict["Threat level"]) if "Threat level" in new_dict else ""
                dict_data["Name"] = str(new_dict["Name"]) if "Name" in new_dict else ""
                dict_data["Application_path"] = str(new_dict["Application path"]) if "Application path" in new_dict else ""
                dict_data["Process_ID"] = str(new_dict["Process ID"]) if "Process ID" in new_dict else ""
                dict_data["Reason"] = str(new_dict["Reason"]) if "Reason" in new_dict else ""
                dict_data["Precision"] = str(new_dict["Precision"]) if "Precision" in new_dict else ""
                dict_data["Type"] = str(new_dict["Type"]) if "Type" in new_dict else ""
                dict_data["Object"] = str(new_dict["Object"]) if "Object" in new_dict else ""
                dict_data["Object_type"] = str(new_dict["Object type"]) if "Object type" in new_dict else ""
                dict_data["SHA256"] = str(new_dict["SHA256"]) if "SHA256" in new_dict else ""
                dict_data["Event_des_type"] = str(new_dict["Event type"]) if "Event type" in new_dict else ""

                dict_data['time']= int(dateutil.parser.parse(e_pub).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%s"))
                dict_data['timeepoch']= int(dateutil.parser.parse(e_pub).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%s"))
              
                 # for rule builder
                if LSHashing_enabled:
                    try:
                        log_hash = LSHashing.generate_hash(json.dumps(dict_data),"KASPERSKY")
                    except:
                        log_hash = ''
                else:
                    log_hash = ''

                dict_data['ls_uid']    = log_hash  
                threat_parq_list.append(dict_data)
                # print(threat_parq_list)
                #----------------------------#
                #execution log to rulebuilder
                #----------------------------#
                redis_queue_data = {"_log_type":"kaspersky_detection_logs","values":dict_data}
                # print redis_queue_data
                
                redisClient.publish(rule_builder_queue_name,json.dumps(redis_queue_data))
            
            
            if event_data.GetValue("task_display_name") in event_list:
                new_dict = {}
                dict_data ={} 
                
                for line in event_data.GetValue("GNRL_EA_DESCRIPTION").splitlines():
                    new_dict[line.split(":")[0]] = line.split(":",1)[1]

                
                    key = new_dict.keys()
                    for k in key:
                        keys.add(k)
                # with open("/opt/linkshadow/dashboard/leo/plugins/installed/kaspersky_endpoint_1667895160_general/sample_event_des.json","a") as f:
                #     f.write("\n")
                #     f.write(json.dumps(new_dict))
                ['raw_message','host_id','event_name','host_name','source_mac','source_ip','event_severity','task_name',"group_name","event_id","event_type","event_type_display_name",'published_time',"registered_time","event_description",'MD5', 'Application type', 'Component', 'Path to object', 'User', 'Object name', 'Database release date', 'Error', 'Result description', 'Threat level', 'Name', 'Application path', 'Process ID', 'Reason', 'Precision', 'Type', 'Object', 'Object type', 'SHA256', 'Event type','ls_uid','time','timeepoch']
                dict_data['raw_message'] = str(event_data).replace("'",'"')
                dict_data['host_id']= str(event_data.GetValue("hostname")) if 'hostname' in event_data else ''
                dict_data['event_name'] = str(event_data.GetValue("hostdn")) if 'hostdn' in event_data else ''
                item_dict_list = get_data_from_assetdb()
                for item_dict in item_dict_list:
                    if "~~" in dict_data['event_name']:
                        dict_data['host_name'] = dict_data['event_name'].split("~~")[0]
                        dict_data['source_mac']= item_dict['mac']
                        dict_data['source_ip']= item_dict['ip']
                        
                    elif "." in dict_data['event_name']:
                        if dict_data['event_name'] == item_dict['host_FQDN_name']:
                            dict_data['host_name'] = item_dict['host_name']
                            dict_data['source_mac']= item_dict['mac']
                            dict_data['source_ip']= item_dict['ip']
                            # dict_data['host_name'] = dict_data['event_name'].split(".")[0].upper()
                            # print(dict_data['host_name'])
                    else:
                        if dict_data['event_name'] ==item_dict['host_name']:
                            dict_data['host_name'] = dict_data['event_name']
                            dict_data['source_mac']= item_dict['mac']
                            dict_data['source_ip']= item_dict['ip']
                

                dict_data['event_severity'] = str(event_data.GetValue("GNRL_EA_SEVERITY")) if 'GNRL_EA_SEVERITY' in event_data else ''
                dict_data['task_name'] = str(event_data.GetValue("task_display_name")) if 'task_display_name' in event_data else ''
                dict_data["group_name"] = str(event_data.GetValue("group_name")) if "group_name" in event_data else ''
                dict_data["event_id"] = str(event_data.GetValue("event_id")) if "event_id" in event_data else ''
                dict_data["event_type"] = str(event_data.GetValue("event_type")) if "event_type" in event_data else ''
                dict_data["event_type_display_name"] = str(event_data.GetValue("event_type_display_name")) if "event_type_display_name" in event_data else ''
                
                event_pub = str(event_data.GetValue("rise_time")['value']) if "rise_time" in event_data else ''
                e_pub = event_pub.replace("T", " ").replace("Z","")
                dict_data['published_time'] = dateutil.parser.parse(e_pub).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%Y/%m/%d %H:%M:%S")
                event_reg = str(event_data.GetValue("registration_time")['value']) if "registration_time" in event_data else ''
                e_reg = event_reg.replace("T", " ").replace("Z","")
                dict_data["registered_time"] = dateutil.parser.parse(e_reg).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%Y/%m/%d %H:%M:%S")
                dict_data["event_description"] = json.dumps(event_data.GetValue("GNRL_EA_DESCRIPTION").replace("'","").replace("'","").strip('\"')) if 'GNRL_EA_DESCRIPTION' in event_data else ''
                
                dict_data["MD5"] = str(new_dict["MD5"]) if "MD5" in new_dict else ""
                dict_data["Application_type"] = str(new_dict["Application type"]) if "Application type" in new_dict else ""
                dict_data["Component"] = str(new_dict["Component"]) if "Component" in new_dict else ""
                dict_data["Path_to_object"] = str(new_dict["Path to object"]) if "Path to object" in new_dict else ""
                dict_data["User"] = str(new_dict["User"]) if "User" in new_dict else ""
                dict_data["Object_name"] = str(new_dict["Object name"]) if "Object name" in new_dict else ""
                dict_data["Database_release_date"] = str(new_dict["Database release date"]) if "Database release date" in new_dict else ""
                dict_data["Error"] = str(new_dict["Error"]) if "Error" in new_dict else ""
                dict_data["Result_description"] = str(new_dict["Result description"]) if "Result description" in new_dict else ""
                dict_data["Threat_level"] = str(new_dict["Threat level"]) if "Threat level" in new_dict else ""
                dict_data["Name"] = str(new_dict["Name"]) if "Name" in new_dict else ""
                dict_data["Application_path"] = str(new_dict["Application path"]) if "Application path" in new_dict else ""
                dict_data["Process_ID"] = str(new_dict["Process ID"]) if "Process ID" in new_dict else ""
                dict_data["Reason"] = str(new_dict["Reason"]) if "Reason" in new_dict else ""
                dict_data["Precision"] = str(new_dict["Precision"]) if "Precision" in new_dict else ""
                dict_data["Type"] = str(new_dict["Type"]) if "Type" in new_dict else ""
                dict_data["Object_type"] = str(new_dict["Object type"]) if "Object type" in new_dict else ""
                dict_data["Object"] = str(new_dict["Object"]) if "Object" in new_dict else ""
                dict_data["SHA256"] = str(new_dict["SHA256"]) if "SHA256" in new_dict else ""
                dict_data["Event_des_type"] = str(new_dict["Event type"]) if "Event type" in new_dict else ""
              
                dict_data['time']= int(dateutil.parser.parse(e_pub).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%s"))
                dict_data['timeepoch']= int(dateutil.parser.parse(e_pub).replace(tzinfo=pytz.UTC).astimezone(dateutil.tz.tzlocal()).strftime("%s"))
                
                
                # for rule builder
                if LSHashing_enabled:
                    try:
                        log_hash = LSHashing.generate_hash(json.dumps(dict_data),"KASPERSKY")
                    except:
                        log_hash = ''
                else:
                    log_hash = ''

                dict_data['ls_uid']    = log_hash  
                threat_parq_list.append(dict_data)
                # print(threat_parq_list)
                #----------------------------#
                #execution log to rulebuilder
                #----------------------------#
                redis_queue_data = {"_log_type":"kaspersky_detection_logs","values":dict_data}
                # print redis_queue_data
                
                redisClient.publish(rule_builder_queue_name,json.dumps(redis_queue_data))
    # with open("/opt/linkshadow/dashboard/leo/plugins/installed/kaspersky_endpoint_1667895160_general/sample_event_key.txt","a") as f:
    #     f.write("\n")
    #     f.write(str(keys))
    kaspersky_detection_logs_parquet(threat_parq_list)

def kaspersky_detection_logs_parquet(formatted_datalist):
    table_list =[]
    for dic in formatted_datalist:

        keys_dict = {i:dic[i] for i in EVENT_KEYS}

        date = datetime.fromtimestamp(dic['time']).strftime('%d-%m-%Y')
        log_hour = datetime.fromtimestamp(dic['time']).strftime('%H')

        keys_dict.update({"date":date,"log_hour":log_hour})
        table_list.append(keys_dict)
    
    fieldTypeMappingParquet = {'host_id':pa.string(),'event_name':pa.string(),'host_name':pa.string(),'source_mac':pa.string(),'source_ip':pa.string(),'event_severity':pa.string(),'task_name':pa.string(),"group_name":pa.string(),"event_id":pa.string(),"event_type":pa.string(),"event_type_display_name":pa.string(),'published_time':pa.string(),"registered_time":pa.string(),"event_description":pa.string(),'MD5':pa.string(), 'Application_type':pa.string(), 'Component':pa.string(), 'Path_to_object':pa.string(), 'User':pa.string(), 'Object_name':pa.string(), 'Database_release_date':pa.string(), 'Error':pa.string(), 'Result_description':pa.string(), 'Threat_level':pa.string(), 'Name':pa.string(), 'Application_path':pa.string(), 'Process_ID':pa.string(), 'Reason':pa.string(), 'Precision':pa.string(), 'Type':pa.string(), 'Object':pa.string(), 'Object_type':pa.string(), 'SHA256':pa.string(), 'Event_des_type':pa.string(),'ls_uid':pa.string(),'raw_message':pa.string(),'time':pa.int64(),'timeepoch':pa.int64()}
    # fieldTypeMappingParquet = {'host_name':pa.string(),'event_name':pa.string(),'host_id':pa.string(),'source_mac':pa.string(),'source_ip':pa.string(),'event_severity': pa.string(),'task_name': pa.string(),"group_name": pa.string(),"event_id": pa.string(),"event_type": pa.string(),"event_type_display_name": pa.string(),'published_time': pa.string(),"registered_time": pa.string(),"event_description": pa.string(),"User": pa.string(),"component": pa.string(),"result_description": pa.string(),"object_type": pa.string(),"path": pa.string(),"threat_name": pa.string(),"reason": pa.string(),'raw_message': pa.string(),'time':pa.int64(),'timeepoch':pa.int64()}
    deviceBasedSchemaDict = pa.schema([(k,fieldTypeMappingParquet[k]) for k in EVENT_KEYS])

    schema = deviceBasedSchemaDict
    schema = schema.append(pa.field("log_hour",pa.string()))
    schema = schema.append(pa.field("date",pa.string()))

    df = pd.DataFrame(data=table_list)

    table = pa.Table.from_pandas(df,schema=schema)
    pq.write_to_dataset(table, root_path="/data/datastore/sqlite3/plugins/"+str(PLUGIN_NAME)+"/kaspersky_detection_logs",partition_cols=['date', 'log_hour'])

#----------------------------#
# Plugin Action Frontend 
#----------------------------#


def FindHostTask(server, hostId, strDisplayName):

    print('Searching for a task for the host', strDisplayName)


    oHostGroup = KlAkHostGroup(server)

    strSrvObjId = oHostGroup.GetHostTasks(hostId).RetVal()
     
    oHostTasks = KlAkHostTasks(server)
    
    #Host for Network Agent gateway connection is: desktop-oatlb2i.linkshadow.local  that corresponds to device DESKTOP-OATLB2I in group KATA

    oHostTasks.ResetTasksIterator(strSrvObjId, '', '', '', '', '')

    pTaskData = None

    while True:
        
        pTaskData = oHostTasks.GetNextTask(strSrvObjId).OutPar('pTaskData')
        
        if pTaskData == None or len(pTaskData) == 0:

            break

        strDN = pTaskData['TASK_INFO_PARAMS']['DisplayName']
        
        if strDN == strDisplayName:

            print('Task ' + strDN + ' found')

            break
 
    return pTaskData

#find host name by host display name, hostaddress, hostid 
def getHostFromDb(mac):
    
    mac = mac.upper()
    # raise ValueError(mac)
    try:
        host_db = '/data/datastore/sqlite3/plugins/'+str(PLUGIN_NAME)+'/kaspersky_asset_info.db3'
        
        if os.path.exists(host_db):
            
            conn = sqlite3.connect(host_db)
            c = conn.cursor()

            if (mac!=''):
                query = 'SELECT host_FQDN_name,host_name,host_id FROM kaspersky_asset_info WHERE source_mac LIKE "%'+mac+'%" ;' #isolation_status
                  
            qry_data  = c.execute(query).fetchone()
           
            host = {"host_FQDN_name":qry_data[0],"host_name":qry_data[1],"host_id":qry_data[2],"isolation_status":""}
            
            
        else:
            host = {"host_FQDN_name":"","host_name":"","host_id":"","isolation_status":""}
    except:
        
        host = {"host_FQDN_name":"","host_name":"","host_id":"","isolation_status":""}

    return host

# prepare token for gateway authentication
def CreteGatewayToHost(server, server_url, hostId):
    
    print ('-- Prepare Network Agent gateway connection --')

    token = PrepareNagentGatewayConnection(server, wsHostName = hostId) # prepare token to connect to Network Agent on the current device; or use the device FQDN here

    server = ConnectNagentGatewayAuth(server_url, token)

    return server


def PrepareNagentGatewayConnection(server_main, server_parent_on_hierarchy = None, wsHostName = '', arrLocation = []):

    """ Prepares token for gateway connection to Network Agent; see 'Creating gateway connections' section in Kaspersky Security Center OpenAPI documentation

        arrLocation is updated with Network Agent location, can be used in creating chain of locations down by hierarchy """

    if wsHostName == '':

        raise Exception('no hosts found on Administration Server, nothing to demonstrate as Network Agent gateway connection') 

    if server_parent_on_hierarchy == None:

        server_parent_on_hierarchy = server_main

    # step 1: get Network Agent location    

    cgwHelper = KlAkCgwHelper(server_parent_on_hierarchy)

    nagentLocation = cgwHelper.GetNagentLocation(wsHostName).RetVal()    

    # Step 2. Build locations list

    arrLocation.append(paramParams(nagentLocation))

    # step 3: prepare gateway connection to main server with locations array built on previous step

    gatewayConnection = KlAkGatewayConnection(server_main)

    response = gatewayConnection.PrepareGatewayConnection(arrLocation)

    token_on_nagent = response.OutPar('wstrAuthKey')

    # use token for further gateway connection to Network Agent

    return token_on_nagent  

def ConnectNagentGatewayAuth(server_url, gw_token):

    """ Connect Network Agent by using gateway connection.

        Token for gateway connection is prepared with PrepareNagentGatewayConnection(...) """

    print ('Main Kaspersky Security Center Administration Server address:', server_url)

    
    server = KlAkAdmServer.CreateGateway(server_url, gw_token, False)
    

    if server.connected:

        print ('Network Agent is connected successfully.')

    else:

        print ('Failed to connect Network Agent.')

        

    return server

def StartHostTask(nagHstCtl, taskTsId, strProductName, strProductVersion):

    nagHstCtl.SendTaskAction(strProductName, strProductVersion, taskTsId, 5)

def WaitTaskCompletion(nagHstCtl, taskTsId, strProductName, strProductVersion):    

    pFilter = KlAkParams({})

    pFilter.AddParams('klhst-rt-TskInfo', {'klhst-ProductName':strProductName}) 

 
    n = 0

    bDone = False

    while n < 20 or bDone:

        info = nagHstCtl.GetHostRuntimeInfo(pFilter).RetVal()['klhst-rt-TskInfo'][strProductName]

        bFoundInfo = False

        for taskinfo in KlAkArray(info['klhst-rt-TskArray']):

            if taskinfo['taskStorageId'] == taskTsId:

                print('Current task state:', taskinfo['taskState'])

                bFoundInfo = True               

                if taskinfo['taskState'] != 1: # Not running

                    print('Task is complete')

                    bDone = True

                    break

                    

        if not bFoundInfo:

            print('Task is complete')

            break

            

        time.sleep(1)

        n += 1

def action_functions(action = '', data={}):

    settingsData = get_settings_data()
    if(len(settingsData) == 0):
      return {'status':'error','message':'Not Authorised'}
    else:
        # if(action == 'getActions'):
        #     # raise ValueError(data.get('mac',''))
        #     # mac = '44:E5:17:98:30:54'
        #     mac  = data.get('mac','')
        #     ip   = data.get('ip','')
        #     host = getHostFromDb(mac,ip)
        #     return {'status':'success','data':host}
        if(action == 'apply_action'):
            settings_data = get_settings_data()
            for settings in settings_data:
                
                server_address = settings['ipAddress']
                server_port = settings['port']
                username = settings['username']
                password = settings['password']
                server_url = 'https://' + server_address + ':' + str(server_port)
                server = GetServer(server_address,server_port,username,password)
                
                mac  = data.get('mac','')
                ip   = data.get('ip','')
                host = getHostFromDb(mac)
                
                hostId = host.get('host_id','')
                hostaddress = host.get('host_FQDN_name','')
                
                strIsolate = 'Network isolation'
                strUnblock = 'Termination of network isolation'
                pTaskData = FindHostTask(server,hostId,strIsolate)
                print(pTaskData)
                
                taskTsId = pTaskData['TASK_UNIQUE_ID']

                strProductName = pTaskData['TASKID_PRODUCT_NAME']

                strProductVersion = pTaskData['TASKID_VERSION']

                nagent = CreteGatewayToHost(server, server_url, hostId)
    
                nagHstCtl = KlAkNagHstCtl(nagent)

                StartHostTask(nagHstCtl, taskTsId, strProductName, strProductVersion)

                WaitTaskCompletion(nagHstCtl, taskTsId, strProductName, strProductVersion)


#----------------------------#
#        Main
#----------------------------#
# first function to be called
def main():
    test_connection_before_run()
    
    status_json = get_stats_data()
    statistics_json = status_json.get('statistics', {})
    settings_data = get_settings_data()
    
    for settings in settings_data:
        
        ipAddress = settings['ipAddress']
        port = settings['port']
        username = settings['username']
        password = settings['password']
        server = GetServer(ipAddress,port,username,password)
        grp_items = find_groups(server)
        for group in grp_items:
            if group =="Managed devices" or group =="KATA":
                group_id =  grp_items[group]  
                FindHostsByQueryString(server, "(KLHST_WKS_GROUPID=\"" + str(group_id) + "\")")
        
        # functions to call events
        get_kasp_events_malware(server)
        get_kasp_events_nw(server)
        get_kasp_events_file(server)
        get_kasp_events_web(server)
        get_kasp_events_firewall(server)
        get_kasp_events_device(server)
        get_kasp_events_mail(server)
        get_kasp_events_behavior(server)
        get_kasp_events_adaptive(server)
        get_kasp_events_host(server)
        get_kasp_events_exploit(server)
        get_kasp_events_web_control(server)
        
        #code without package

        # FindHostsByQueryString(server, "(KLHST_WKS_GROUPID=\"" + str(grp_id[0]) + "\")")
        # username =username.encode('ascii')
        # password =password.encode('ascii')
        # session = requests.session()
        # user = b64encode(username).decode("utf-8")
        # pwd = b64encode(password).decode("utf-8")
        # string_accessor = login_return.get('data','')

        # print(string_accessor)
        # search_result= get_search_results(ipAddress,port,string_accessor,session)
        # print(search_result)
        # group = kaspersky_host_group(search_result)
        
        # groupId = group['gId']
       
        # kaspersky_host_api(ipAddress,port,groupId,session)
        # kaspersky_threat_api(ipAddress,port,groupId,session)
        


if __name__ == "__main__":
    main()
    # get_blockcount(1670911556)
    # action_functions(action = "apply_action", data={"mac":"00:50:56:9d:61:6e"})
    # get_asset_list('3day')
    # get_sqlite_data({"mac":"00:50:56:9d:61:6e","ip":"","time_filter":"3day"})
    # get_sqlite_data({"mac":"00:0c:29:8b:59:40","ip":"","time_filter":"3day"})
    

