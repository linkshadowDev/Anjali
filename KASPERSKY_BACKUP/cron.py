import json
from datetime import datetime, timedelta
import os
import sys
import imp
import subprocess
import ast

path = os.path.dirname(os.path.abspath(__file__))  + '/main.py'
# main = imp.load_source(path)

sys.path.insert(0, '/opt/linkprocess/')
from module_v3.lib.services import Services as LSServices
redisClient = LSServices.get_redis_client()
from module_v3.logging.logservice import log_service as logService, log_service_timed as logServiceTimed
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
            except:
                pass
    return data

def write_json(path, data):
    if os.path.isfile(path):
        with open(path, 'w') as json_file:
            json.dump(data, json_file)


def plugin_actions(data):
    # raise ValueError(data)
    if 'WSGIRequest' in str(type(data)):
        
        
        if data.GET.get('action') == 'downloadcsv':  
            # raise ValueError(data)
            python3_path = '/data/lsdev/python3_venv/bin/python'
            python3_execute_path = '/opt/linkshadow/dashboard/leo/plugins/installed/kaspersky_endpoint_1667895160_general/python3_execute.py'
            # raise ValueError(python3_path, python3_execute_path, json.dumps({'fnname':'downloadasset', 'mainFilePath': path,'arguments':data.GET.dict()}))
            process = subprocess.Popen([python3_path, python3_execute_path, json.dumps({'fnname':'downloadasset', 'mainFilePath': path,'arguments':data.GET.dict()})], stdout=subprocess.PIPE) 
            results, err = process.communicate()
            # res = results.split("___result___")[1]
            # res = json.loads(results.split("___result___")[1])
            # return {'asset_list':res}
            res = results.split("___result___")[1]
            return json.loads(res)

    if data.get('action') and data.get('action') == 'testConnection':
        
        python3_path = '/data/lsdev/python3_venv/bin/python'
        python3_execute_path = '/opt/linkshadow/dashboard/leo/plugins/installed/kaspersky_endpoint_1667895160_general/python3_execute.py'
        process = subprocess.Popen([python3_path, python3_execute_path, json.dumps({'fnname':'test_connection', 'mainFilePath': path,"arguments":data})], stdout=subprocess.PIPE)
        results, err = process.communicate()
        try: 
            res = results.split("___result___")[1]
            return json.loads(res)
        except Exception as e:
            raise ValueError(e)
            return {"data": []}
        
    elif data.get('action') and data.get('action') == 'getCustomPluginSettings': 
        
        python3_path = '/data/lsdev/python3_venv/bin/python'
        python3_execute_path = '/opt/linkshadow/dashboard/leo/plugins/installed/kaspersky_endpoint_1667895160_general/python3_execute.py'
        
        process = subprocess.Popen([python3_path, python3_execute_path, json.dumps({'fnname':'get_settings_data', 'mainFilePath': path})], stdout=subprocess.PIPE) 
        results, err = process.communicate() 
        # raise ValueError(results)
        
        try: 
            res = results.split("___result___")[1]
            return {"data": json.loads(res)}
        except Exception as e:
            raise ValueError(e)
            return {"data": []}

        # res = main.get_settings_data()
        # return {"data": res}
        
    elif data.get('action') and data.get('action') == 'savePluginSettings':
        
        python3_path = '/data/lsdev/python3_venv/bin/python'
        python3_execute_path = '/opt/linkshadow/dashboard/leo/plugins/installed/kaspersky_endpoint_1667895160_general/python3_execute.py'
        process = subprocess.Popen([python3_path, python3_execute_path, json.dumps({'fnname':'save_plugin_settings', 'mainFilePath': path,"arguments":data})], stdout=subprocess.PIPE)
        results, err = process.communicate()
        # raise ValueError(results)
        try: 
            res = results.split("___result___")[1]
            return json.loads(res)
        except Exception as e:
            raise ValueError(e)
            return {"data": []}
        # return main.save_plugin_settings(data)
    
    elif data.get('action') and data.get('action') == 'deletePluginSettings':
        
        python3_path = '/data/lsdev/python3_venv/bin/python'
        python3_execute_path = '/opt/linkshadow/dashboard/leo/plugins/installed/kaspersky_endpoint_1667895160_general/python3_execute.py'
        process = subprocess.Popen([python3_path, python3_execute_path, json.dumps({'fnname':'delete_plugin_settings', 'mainFilePath': path,"arguments":data})], stdout=subprocess.PIPE)
        results, err = process.communicate()
        res = results.split("___result___")[1]
        return json.loads(res)
        # return main.delete_plugin_settings(data)
    
#----------------------------#
# Plugin Frontend
#----------------------------#      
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
    mac = data.get('mac','')
    ip = data.get('ip','')
    
    dataFunction = data.get('dataFunction')
    pluginDetails = data.get('plugin')
    timeFilter = data.get('filterTime')
    path = dirname + '/' + template
    html = read_file(path)
    # raise ValueError(data)
    html = html.replace('__pluginId__', pluginDetails['id'])
    html = html.replace('__pluginName__', pluginDetails['name'])
    html = html.replace('__mac__', mac)
    html = html.replace('__ip__', ip)
    
    html = html.replace('__pluginDataFunction__', dataFunction)
    html = html.replace('__timeFilter__', timeFilter)
    return html


def get_plugin_frontend_data(data):

    if data.get('data_function'):

        if data.get('data_function') == 'get_sqlite_data':
            python3_path = '/data/lsdev/python3_venv/bin/python'
            python3_execute_path = '/opt/linkshadow/dashboard/leo/plugins/installed/kaspersky_endpoint_1667895160_general/python3_execute.py'
            process = subprocess.Popen([python3_path, python3_execute_path, json.dumps({'fnname':'get_sqlite_data', 'mainFilePath': path,"arguments":data})], stdout=subprocess.PIPE)
            results, err = process.communicate()
            
            res = json.loads(results.split("___result___")[1])
            # raise ValueError(res)
            return res
            return main.get_sqlite_data(data['mac'],data['ip'], data.get('time_filter'))
        elif data.get('data_function') == 'get_asset_list':

            timeframe = data.get("time_filter")
            
            python3_path = '/data/lsdev/python3_venv/bin/python'
            python3_execute_path = '/opt/linkshadow/dashboard/leo/plugins/installed/kaspersky_endpoint_1667895160_general/python3_execute.py'
            # raise ValueError(python3_path, python3_execute_path, json.dumps({'fnname':'get_asset_list', 'mainFilePath': path,"arguments":timeframe}))
            process = subprocess.Popen([python3_path, python3_execute_path, json.dumps({'fnname':'get_asset_list', 'mainFilePath': path,"arguments":timeframe})], stdout=subprocess.PIPE)
            # raise ValueError(process.communicate())
            results, err = process.communicate()
        
            # raise ValueError(results.split("___result___")[1])
            res = json.loads(results.split("___result___")[1])
            return {'asset_list':res}
            return res
            asset_list = main.get_asset_list(data.get('time_filter'))
            # raise ValueError(data.get('time_filter'))
            return {'asset_list':asset_list}
    return {}

def get_blockcount_data(data):
    
    # print ('get_blockcount_data',data)
    python3_path = '/data/lsdev/python3_venv/bin/python'
    python3_execute_path = '/opt/linkshadow/dashboard/leo/plugins/installed/kaspersky_endpoint_1667895160_general/python3_execute.py'
    # raise ValueError(python3_path, python3_execute_path, json.dumps({'fnname':'get_blockcount', 'mainFilePath': path,"arguments":data}))
    process = subprocess.Popen([python3_path, python3_execute_path, json.dumps({'fnname':'get_blockcount', 'mainFilePath': path,"arguments":data})], stdout=subprocess.PIPE)
    results, err = process.communicate()
    r = results.decode("utf-8")
   
    res = json.loads(r.split("___result___")[1])
    return res
    
def initiate():
    try:
        python3_path = '/data/lsdev/python3_venv/bin/python'
        python3_execute_path = '/opt/linkshadow/dashboard/leo/plugins/installed/kaspersky_endpoint_1667895160_general/python3_execute.py'
        process = subprocess.Popen([python3_path, python3_execute_path, json.dumps({'fnname':'main', 'mainFilePath': path})], stdout=subprocess.PIPE)
        results, err = process.communicate()
        
        # main.main()
        status_json = read_json(statsPath)
        status_json["lastCronRuntime"] = str(datetime.now())
        write_json(statsPath, status_json)
        print ("completed everything, including updating last cron runtime")
        print (status_json)
    except Exception as ex:
        print(ex)



if __name__ == "__main__": 
    initiate()
    # get_blockcount_data(1670911556)
