import json
import os
import sqlite3
from collections import OrderedDict

PLUGIN_NAME='kaspersky_endpoint_1667895160'



def health():
    
    dbPath = "/data/datastore/sqlite3/plugins/"+str(PLUGIN_NAME)+"/kaspersky_asset_info.db3"
    if os.path.exists(dbPath):
       
       con=sqlite3.connect(dbPath)
       c=con.cursor()
       
       query = "select DISTINCT CPU_architecture_str ,count(CPU_architecture_str)from kaspersky_asset_info GROUP by CPU_architecture_str;"
       data = c.execute(query).fetchall()
       
       data_dict = dict(data)
       
       return data_dict
    else:
       return {}    

def create_query(full_db_path, time, argData=None):
    
    output = health()
    # print (output)
    final_output = []
    for k, v in output.iteritems():
        final_output.append({'label': k, 'value': v})
    
    print (final_output)
    return final_output

def create_query_new(full_db_path, time, argData=None):
    
    output = health()
    output = OrderedDict(sorted(output.items(), key=lambda t: int(t[1]),reverse=True))
    
    data_dict = {}
    final_output = []
    for index, row in enumerate(output):

        dataTuple_0 = {}
        dataTuple_0['health'] = row
        data_tuple = (json.dumps(dataTuple_0), output[row])
        final_output.append(data_tuple)
        
    data_dict['data'] = final_output

    print (data_dict)
    return data_dict

if __name__ == "__main__":
    # create_query('', "24")
    create_query_new('', "24")
    # httpEvents()