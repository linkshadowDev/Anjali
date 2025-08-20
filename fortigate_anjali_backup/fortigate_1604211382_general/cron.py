import json
from datetime import datetime, timedelta
import os
import sys

# sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# import main

import imp
path = os.path.dirname(os.path.abspath(__file__))  + '/main.py'
main = imp.load_source('', path)


sys.path.insert(0, '/opt/linkprocess/')
from module.lib.services import Services as LSServices
redisClient = LSServices.get_redis_client()
from module.logging.logservice import log_service as logService, log_service_timed as logServiceTimed
logger_t = logServiceTimed()


dirname, filename = os.path.split(os.path.abspath(__file__))
statsPath = str(dirname + '/stats.json')


def read_file(path):
    data = ''
    if os.path.isfile(path):
        with open(path, "r") as file:
            data = file.read()
    return data

def read_json(path):
    data = {}
    if os.path.isfile(path):
        with open(path) as f:
            try:
                data = json.load(f)
            except Exception as ex:
                # raise ValueError(ex, path)
                pass
    return data


def write_json(path, data):
    if os.path.isfile(path):
        with open(path, 'w') as json_file:
            json.dump(data, json_file)



# def plugin_actions(data):
#     if data.get('action') and data.get('action') == 'testconnection':
#         token = main.generate_token(data)
#         if token:
#             return {'status': '1'}
#         else:
#             return {'status': '0'}
def plugin_actions(data):
    if data.get('action') and data.get('action') == 'saveCustomSettings':
        res = main.saveCustomSettings(data)
        path = dirname + '/settings.json'
        blockedIpsPath = dirname + '/blockedIps.json'
        json_data = read_json(path)
        try:
            blocked_data = read_json(blockedIpsPath)
            raise ValueError(blocked_data)
        except Exception as e:
            # raise ValueError(e)
            blocked_data = []
        
        res = {
            "message": "Success",
            "data": json_data, 
            "blockedIps": blocked_data
        }
        return res
    
    elif data.get('action') and data.get('action') == 'block_ip':
        # raise ValueError(data)
        res = main.ipBlock(data)
        # raise ValueError(res)
        return {"res":res}
    elif data.get('action') and data.get('action') == 'unblock_ip':
        res_ = main.unblock_ip(data)
        # raise ValueError('res',res_)
        return {"res_":res_}
    elif data.get('action') == 'deleteSettings':
        res = main.deleteSettings(data)
        return res
    elif data.get('action') and data.get('action') == 'getCustomPluginSettings':
        path = dirname + '/settings.json'
        blockedIpsPath = dirname + '/blockedIps.json'
        json_data = read_json(path)
        try:
            blocked_data = read_json(blockedIpsPath)
        except Exception as e:
            # raise ValueError(e)
            blocked_data = []
        
        res = {
        "data": json_data, 
        "blockedIps": blocked_data
        }
        return res
    elif data.get('action') and data.get('action') == 'getBlockedIPs':
        ipAddr = data.get("IPAddress")
        firewallname = data.get("firewalName")
        blockedIpsPath = dirname + '/blockedIps.json'
        try:
            full_blocked_data = read_json(blockedIpsPath)
            blocked_data = {}
            for d in full_blocked_data:
                

                if d['plugin_name'] == firewallname:
                    blocked_data = d
                    break
        except Exception as e:
            
            blocked_data = []
        
        res = {
            "msg": "success",
            "blockedIps": blocked_data
        }
        return res
    elif data.get('action') and data.get('action') == 'testconnection':
        res = main.testConnection(data)
        return res
    elif data.get('action') and data.get('action') == 'getActionDataForFrontend':

        settingsFilePath = dirname + '/settings.json'
        blockedIpFilePath = dirname + '/blockedIps.json'
        configFilePath = dirname + '/config.json'
        settingsData = read_json(settingsFilePath)
        configData = read_json(configFilePath)

        content = {}
        content['id'] = configData['id']
        content['pluginName'] = configData['pluginName']
        content['settings'] = []
        for setting in settingsData:
            content['settings'].append({"name": setting['name'], "ip": setting['IPAddress']})

        if os.path.exists(blockedIpFilePath):
            blocked_data = read_json(blockedIpFilePath)
            content['blockedIps'] = blocked_data

        if 'actions' in configData['categories'].keys():
            if len(configData['categories']['actions']) > 0:
                content['actions'] = []
                for action in configData['categories']['actions']:
                    content['actions'].append(action)
 

        return {"msg":"success", "data":content}
    elif data.get('action') and data.get('action') =='getvdom':
        # raise ValueError(data)
        res = main.getvdom(data)
        return res
    elif data.get('action') and data.get('action') =='getAddressGroup':
        # raise ValueError(data)
        res = main.getaddressGroups(data)
        return res



def get_plugin_action_frontend_template(data):
    template = data.get('template')
    pluginDetails = data.get('plugin')
    path = dirname + '/' + template
    html = read_file(path)
    # raise ValueError(data)
    html = html.replace('__pluginId__', pluginDetails['id'])
    html = html.replace('__pluginName__', pluginDetails['name'])
    return html

def get_plugin_frontend_template(data):
    template = data.get('template')
    mac = data.get('mac')
    dataFunction = data.get('dataFunction')
    pluginDetails = data.get('plugin')
    timeFilter = data.get('filterTime')
    path = dirname + '/' + template
    html = read_file(path)
    # raise ValueError(data)
    html = html.replace('__pluginId__', pluginDetails['id'])
    html = html.replace('__pluginName__', pluginDetails['name'])
    html = html.replace('__mac__', mac)
    html = html.replace('__pluginDataFunction__', dataFunction)
    html = html.replace('__timeFilter__', timeFilter)
    return html



def get_plugin_frontend_data(data):
    if data.get('data_function'):
        if data.get('data_function') == 'get_vulnerability_data':
            # TODO - chittappan, add timeframe
            # data['mac'] = '00:16:3e:a3:75:b9' #test
            return main.get_sqlite_data(data['mac'], data.get('time_filter'))


def initiate():
    try:
        main.main()

        settings = read_json(statsPath)
        settings["lastCronRuntime"] = str(datetime.now())
        write_json(statsPath, settings)
        print("completed everything, including updating last cron runtime")
    except Exception as ex:
        print(ex)



if __name__ == "__main__": 
    initiate()
